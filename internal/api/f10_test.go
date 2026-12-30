package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

var (
	cachedTestPEMOnce sync.Once
	cachedTestPEM     string
)

func testSelfSignedPEM() string {
	cachedTestPEMOnce.Do(func() {
		priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "test.example.com"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
		cachedTestPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	})
	return cachedTestPEM
}

func TestF10ImportExportCloneAndTLSA(t *testing.T) {
	x := newTester(t)
	x.addZone("example.com")
	admin := x.signedIn("admin", true, false)

	// 1. Dry-run import (Cloudflare JSON).
	cfJSON := `{"result": [
		{"name": "www.example.com", "type": "A", "content": "192.0.2.50", "ttl": 300, "proxied": true},
		{"name": "api.example.com", "type": "AAAA", "content": "2001:db8::50", "ttl": 300}
	]}`
	dry := x.do(call{
		method: post, path: "/zones/example.com/import?dry_run=true", session: admin,
		body: object{"format": "auto", "content": cfJSON},
	}).want(200, "")
	if dry.body["format"] != "cloudflare" || dry.body["imported"] != 2.0 || dry.body["dry_run"] != true {
		t.Fatalf("dry_run import: %s", dry.raw)
	}
	// Verify dry_run did not persist www.
	x.do(call{method: get, path: "/zones/example.com/rrsets/www/A", session: admin}).want(404, "not_found")

	// 2. Real import (Cloudflare JSON).
	imp := x.do(call{
		method: post, path: "/zones/example.com/import", session: admin,
		body: object{"format": "auto", "content": cfJSON},
	}).want(200, "")
	if imp.body["imported"] != 2.0 || imp.body["dry_run"] != false {
		t.Fatalf("real import: %s", imp.raw)
	}
	gotA := x.do(call{method: get, path: "/zones/example.com/rrsets/www/A", session: admin}).want(200, "")
	if got := texts(gotA.body["records"]); len(got) != 1 || got[0] != "192.0.2.50" {
		t.Fatalf("imported www A: %v", got)
	}

	// 3. Export BIND Zone File.
	exp := x.do(call{method: get, path: "/zones/example.com/export", session: admin}).want(200, "")
	if ct := exp.header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("export Content-Type = %q", ct)
	}
	if !strings.Contains(string(exp.raw), "$ORIGIN example.com.") || !strings.Contains(string(exp.raw), "192.0.2.50") {
		t.Fatalf("unexpected BIND export:\n%s", exp.raw)
	}

	// 4. Clone zone.
	cl := x.do(call{
		method: post, path: "/zones/example.com/clone", session: admin,
		body: object{"target": "staging.example.com"},
	}).want(201, "")
	if cl.body["name"] != "staging.example.com" {
		t.Fatalf("cloned zone: %s", cl.raw)
	}
	gotCloneA := x.do(call{method: get, path: "/zones/staging.example.com/rrsets/www/A", session: admin}).want(200, "")
	if got := texts(gotCloneA.body["records"]); len(got) != 1 || got[0] != "192.0.2.50" {
		t.Fatalf("cloned www A: %v", got)
	}

	// 5. TLSA from PEM helper.
	tlsa := x.do(call{
		method: post, path: "/tools/tlsa-from-pem", session: admin,
		body: object{"pem": testSelfSignedPEM(), "usage": 3, "selector": 1, "matching": 1},
	}).want(200, "")
	rec, _ := tlsa.body["record"].(string)
	if !strings.HasPrefix(rec, "3 1 1 ") || len(rec) != 6+64 {
		t.Fatalf("unexpected TLSA record: %q", rec)
	}
}

type errNoOwnerOnImportStore struct {
	Store
}

func (e *errNoOwnerOnImportStore) CommitRRsets(_ context.Context, _ string, _ store.Source, dry bool, _ []store.RRsetEdit, _ func(context.Context) error, _ func(context.Context, dns.Name, dns.Name) error, _ ...store.RRsetCommitOptions) (store.Result, error) {
	if dry {
		return store.Result{Problems: []*store.ItemError{{Index: 0, Err: store.ErrNoOwner}}}, nil
	}
	return store.Result{}, &store.InvalidError{Items: []*store.ItemError{{Index: 0, Err: store.ErrNoOwner}}}
}

type conflictOnImportStore struct {
	Store
	conflictOnce sync.Once
	triggered    bool
}

func (c *conflictOnImportStore) CommitRRsets(ctx context.Context, author string, source store.Source, dry bool, edits []store.RRsetEdit, allowed func(context.Context) error, checkPTR func(context.Context, dns.Name, dns.Name) error, opts ...store.RRsetCommitOptions) (store.Result, error) {
	fire := false
	c.conflictOnce.Do(func() {
		fire = true
		c.triggered = true
	})
	if fire {
		return store.Result{}, &store.ConflictError{Items: []store.Conflict{{Index: 0}}}
	}
	return c.Store.CommitRRsets(ctx, author, source, dry, edits, allowed, checkPTR, opts...)
}

func TestAudit020F10ImportExportCloneHardening(t *testing.T) {
	t.Run("dry_run=true reports Store.Preview problems as 422", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		x.put("example.com", "www", "A", "192.0.2.10")

		// Conflicting CNAME alongside existing A without overwrite must fail in dry_run=true too!
		bind := "www 300 IN CNAME target.example.org.\n"
		dry := x.do(call{
			method: post, path: "/zones/example.com/import?dry_run=true", session: admin,
			body: object{"format": "bind", "content": bind},
		}).want(422, "invalid_request")
		errs := arrayOf(dry.body["errors"])
		if len(errs) == 0 || objectOf(errs[0])["field"] != "content" {
			t.Fatalf("expected content finding on dry_run conflict, got %s", dry.raw)
		}

		// With overwrite=true replacing existing A with CNAME succeeds in both dry_run and commit.
		x.do(call{
			method: post, path: "/zones/example.com/import?dry_run=true", session: admin,
			body: object{"format": "bind", "content": bind, "overwrite": true},
		}).want(200, "")
		x.do(call{
			method: post, path: "/zones/example.com/import", session: admin,
			body: object{"format": "bind", "content": bind, "overwrite": true},
		}).want(200, "")
		x.do(call{method: get, path: "/zones/example.com/rrsets/www/A", session: admin}).want(404, "not_found")
		gotCNAME := x.do(call{method: get, path: "/zones/example.com/rrsets/www/CNAME", session: admin}).want(200, "")
		if got := texts(gotCNAME.body["records"]); len(got) != 1 || got[0] != "target.example.org." {
			t.Fatalf("expected overwritten CNAME, got %v", got)
		}
	})

	t.Run("import concurrent conflict returns 412 version_conflict (not 500)", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		cs := &conflictOnImportStore{Store: x.Store}
		x.Store = cs

		x.do(call{
			method: post, path: "/zones/example.com/import", session: admin,
			body: object{"format": "bind", "content": "a 300 IN A 192.0.2.1\n"},
		}).want(412, "version_conflict")
		if !cs.triggered {
			t.Fatal("expected conflictOnImportStore.Commit to be called")
		}
	})

	t.Run("import concurrent zone deletion (ErrNoOwner) returns 404 in both dry_run and commit", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		x.Store = &errNoOwnerOnImportStore{Store: x.Store}

		x.do(call{
			method: post, path: "/zones/example.com/import?dry_run=true", session: admin,
			body: object{"format": "bind", "content": "a 300 IN A 192.0.2.1\n"},
		}).want(404, "not_found")
		x.do(call{
			method: post, path: "/zones/example.com/import", session: admin,
			body: object{"format": "bind", "content": "a 300 IN A 192.0.2.1\n"},
		}).want(404, "not_found")
	})

	t.Run("import exceeding MaxBatchItems fails atomically with 422 and writes nothing", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)

		var sb strings.Builder
		for i := range store.MaxBatchItems + 1 {
			fmt.Fprintf(&sb, "h%04d 300 IN A 192.0.2.%d\n", i, (i%250)+1)
		}
		res := x.do(call{
			method: post, path: "/zones/example.com/import", session: admin,
			body: object{"format": "bind", "content": sb.String()},
		}).want(422, "invalid_request")
		errs := arrayOf(res.body["errors"])
		if len(errs) == 0 || objectOf(errs[0])["field"] != "content" {
			t.Fatalf("expected content finding on oversized import, got %s", res.raw)
		}
		// Atomicity check: h0000 MUST NOT exist!
		x.do(call{method: get, path: "/zones/example.com/rrsets/h0000/A", session: admin}).want(404, "not_found")
	})

	t.Run("export and clone filter inactive RRsets", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)
		x.put("example.com", "www", "A", "192.0.2.1")
		inactiveSets(x) // puts newer www CNAME web. making www A inactive, plus odd/empty/other inactive

		exp := x.do(call{method: get, path: "/zones/example.com/export", session: admin}).want(200, "")
		body := string(exp.raw)
		if strings.Contains(body, "192.0.2.1") || strings.Contains(body, "odd.example.com.") || strings.Contains(body, "empty.example.com.") {
			t.Fatalf("export leaked inactive RRsets:\n%s", body)
		}
		if !strings.Contains(body, "www.example.com.") || !strings.Contains(body, "CNAME") {
			t.Fatalf("export missing active www CNAME:\n%s", body)
		}

		// Clone must succeed (no 422 from inactive conflicting A + CNAME) and omit inactive records.
		x.do(call{
			method: post, path: "/zones/example.com/clone", session: admin,
			body: object{"target": "cloned.example.com"},
		}).want(201, "")
		x.do(call{method: get, path: "/zones/cloned.example.com/rrsets/www/CNAME", session: admin}).want(200, "")
		x.do(call{method: get, path: "/zones/cloned.example.com/rrsets/www/A", session: admin}).want(404, "not_found")
	})

	t.Run("export and clone support secondary zones", func(t *testing.T) {
		x := newTester(t)
		admin := x.signedIn("admin", true, false)
		x.do(call{
			method: post, path: "/zones", session: admin,
			body: object{
				"names": []string{"sec.example"},
				"kind":  "secondary",
				"transfer": object{
					"primaries": []object{{"address": "192.0.2.10:53"}},
				},
			},
		}).want(201, "")

		// Before first transfer: export returns empty BIND header; clone returns 422 (NOT 404).
		emptyExp := x.do(call{method: get, path: "/zones/sec.example/export", session: admin}).want(200, "")
		if !strings.Contains(string(emptyExp.raw), "$ORIGIN sec.example.") {
			t.Fatalf("empty secondary export = %q", string(emptyExp.raw))
		}
		x.do(call{
			method: post, path: "/zones/sec.example/clone", session: admin,
			body: object{"target": "sec-clone-empty.example"},
		}).want(422, "invalid_request")

		// Populate local secondary RRsets (including a non-editable DNSKEY that clone must strip).
		secOrigin := mustName("sec.example.")
		soa, err := dns.ParseRRset(secOrigin, dns.TypeSOA, 3600, []string{"ns1.sec.example. hostmaster.sec.example. 42 3600 600 86400 300"}, secOrigin)
		mustErr(t, err)
		ns, err := dns.ParseRRset(secOrigin, dns.TypeNS, 3600, []string{"ns1.sec.example."}, secOrigin)
		mustErr(t, err)
		www, err := dns.ParseRRset(mustName("www.sec.example."), dns.TypeA, 300, []string{"198.51.100.77"}, secOrigin)
		mustErr(t, err)
		dnskey, err := dns.ParseRRset(secOrigin, dns.TypeDNSKEY, 3600, []string{"257 3 13 AQIDBA=="}, secOrigin)
		mustErr(t, err)
		mustErr(t, x.store.SaveSecondaryZone(t.Context(), store.SecondaryState{
			Zone:        secOrigin,
			Serial:      42,
			State:       "active",
			LastRefresh: time.Now().UTC(),
			ExpireAt:    time.Now().UTC().Add(24 * time.Hour),
		}, []dns.RRset{soa, ns, www, dnskey}))

		// Export returns transferred records.
		exp := x.do(call{method: get, path: "/zones/sec.example/export", session: admin}).want(200, "")
		if !strings.Contains(string(exp.raw), "198.51.100.77") || !strings.Contains(string(exp.raw), "www.sec.example.") {
			t.Fatalf("secondary export missing transferred records:\n%s", string(exp.raw))
		}

		// Clone creates a primary zone with editable records and without DNSSEC keys.
		cl := x.do(call{
			method: post, path: "/zones/sec.example/clone", session: admin,
			body: object{"target": "cloned-sec.example"},
		}).want(201, "")
		if cl.body["kind"] != "primary" || cl.body["dnssec"] != "unsigned" {
			t.Fatalf("cloned secondary zone metadata = %s", cl.raw)
		}
		gotA := x.do(call{method: get, path: "/zones/cloned-sec.example/rrsets/www/A", session: admin}).want(200, "")
		if got := texts(gotA.body["records"]); len(got) != 1 || got[0] != "198.51.100.77" {
			t.Fatalf("cloned secondary www A = %v", got)
		}
		x.do(call{method: get, path: "/zones/cloned-sec.example/rrsets/@/DNSKEY", session: admin}).want(404, "not_found")
	})

	t.Run("clone rejects name length overflow, duplicate target, and >MaxBatchItems with field=target", func(t *testing.T) {
		x := newTester(t)
		x.addZone("a.example")
		admin := x.signedIn("admin", true, false)
		// Create a long owner near 253 bytes under a.example (len("a.example")=9).
		longOwner := strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 40)
		x.put("a.example", longOwner, "A", "192.0.2.5")

		// Cloning onto a longer target zone exceeds 255-byte DNS wire limit -> MUST return 422 field=target (NOT 201!).
		longTarget := strings.Repeat("x", 40) + ".example"
		ov := x.do(call{
			method: post, path: "/zones/a.example/clone", session: admin,
			body: object{"target": longTarget},
		}).want(422, "invalid_request")
		ovErrs := arrayOf(ov.body["errors"])
		if len(ovErrs) == 0 || objectOf(ovErrs[0])["field"] != "target" {
			t.Fatalf("expected target finding on clone overflow, got %s", ov.raw)
		}

		// Duplicate target -> 409 zone_exists with field=target (NOT field=names!).
		x.addZone("exists.example")
		dup := x.do(call{
			method: post, path: "/zones/a.example/clone", session: admin,
			body: object{"target": "exists.example"},
		}).want(409, "zone_exists")
		dupErrs := arrayOf(dup.body["errors"])
		if len(dupErrs) == 0 || objectOf(dupErrs[0])["field"] != "target" {
			t.Fatalf("expected target finding on duplicate clone, got %s", dup.raw)
		}

		// Source zone with >= MaxBatchItems RRsets -> 422 invalid_request with field=target (NOT field=names!).
		x.addZone("huge.example")
		zHuge := mustName("huge.example.")
		for start := 0; start < store.MaxBatchItems; start += 500 {
			var batch []store.EditItem
			for i := start; i < min(start+500, store.MaxBatchItems); i++ {
				owner := mustName(fmt.Sprintf("r%04d.huge.example.", i))
				rr, err := dns.ParseRRset(owner, dns.TypeA, 300, []string{"192.0.2.1"}, zHuge)
				mustErr(t, err)
				batch = append(batch, store.EditItem{Key: store.RRsetKey(zHuge, owner, dns.TypeA), Value: store.Value{RRset: &rr}})
			}
			_, err := x.store.Commit(t.Context(), store.Edit{Author: "admin", Source: store.SourceAPI, Items: batch})
			mustErr(t, err)
		}
		big := x.do(call{
			method: post, path: "/zones/huge.example/clone", session: admin,
			body: object{"target": "huge-copy.example"},
		}).want(422, "invalid_request")
		bigErrs := arrayOf(big.body["errors"])
		if len(bigErrs) == 0 || objectOf(bigErrs[0])["field"] != "target" {
			t.Fatalf("expected target finding on oversized clone, got %s", big.raw)
		}
	})

	t.Run("import, export, and clone honor a.hold(r) concurrency cap", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)

		// Fill all maxLarge slots in x.large.
		for range maxLarge {
			x.large <- struct{}{}
		}
		defer func() {
			for range maxLarge {
				<-x.large
			}
		}()

		for _, tc := range []struct {
			name string
			req  call
		}{
			{"import", call{method: post, path: "/zones/example.com/import", session: admin, body: object{"format": "bind", "content": "a 300 IN A 192.0.2.1\n"}}},
			{"export", call{method: get, path: "/zones/example.com/export", session: admin}},
			{"clone", call{method: post, path: "/zones/example.com/clone", session: admin, body: object{"target": "held.example.com"}}},
		} {
			baseReq := tc.req.request(t)
			start := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			req := baseReq.WithContext(ctx)
			rec := httptest.NewRecorder()
			x.ServeHTTP(rec, req)
			elapsed := time.Since(start)
			cancel()
			if rec.Code == http.StatusOK || rec.Code == http.StatusCreated {
				t.Errorf("%s bypassed a.hold(r) while maxLarge slots were full (status=%d)", tc.name, rec.Code)
			}
			if elapsed < 75*time.Millisecond {
				t.Errorf("%s returned too quickly (%v, status=%d) instead of waiting on a.hold(r)", tc.name, elapsed, rec.Code)
			}
		}
	})
}

func TestAudit021F10F11MetadataRoutingAndImport(t *testing.T) {
	t.Run("import preserves disabled and comment, hides from DNS, round-trips export and clone", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		admin := x.signedIn("admin", true, false)

		// BIND import with disabled record + comment + attempted disabled apex NS (must warn & import enabled).
		bind := strings.Join([]string{
			"$ORIGIN example.com.",
			"@ 3600 IN NS ns1.example.com. ; disabled",
			"active 300 IN A 192.0.2.10 ; comment: live host",
			"paused 300 IN A 192.0.2.99 ; disabled ; comment: maintenance window",
		}, "\n") + "\n"

		imp := x.do(call{
			method: post, path: "/zones/example.com/import", session: admin,
			body: object{"format": "bind", "content": bind},
		}).want(200, "")
		if imp.body["imported"] != 3.0 {
			t.Fatalf("imported = %v, want 3: %s", imp.body["imported"], imp.raw)
		}
		warns := arrayOf(imp.body["warnings"])
		foundApexWarn := false
		for _, w := range warns {
			if strings.Contains(fmt.Sprint(objectOf(w)["message"]), "apex SOA and NS") {
				foundApexWarn = true
			}
		}
		if !foundApexWarn {
			t.Fatalf("expected apex NS warning, got %s", imp.raw)
		}

		// GET /rrsets shows paused with disabled=true and comment.
		paused := x.do(call{method: get, path: "/zones/example.com/rrsets/paused/A", session: admin}).want(200, "")
		if paused.body["disabled"] != true || paused.body["comment"] != "maintenance window" {
			t.Fatalf("paused rrset metadata = %s", paused.raw)
		}
		active := x.do(call{method: get, path: "/zones/example.com/rrsets/active/A", session: admin}).want(200, "")
		if active.body["disabled"] == true || active.body["comment"] != "live host" {
			t.Fatalf("active rrset metadata = %s", active.raw)
		}

		// Served DNS zone MUST contain active and MUST NOT contain paused!
		served := x.store.Zones().Find(mustName("example.com."), dns.TypeSOA)
		if served == nil {
			t.Fatal("example.com missing from served snapshot")
		}
		if r := served.Lookup(mustName("active.example.com."), dns.TypeA); r.Kind != dns.Found {
			t.Fatalf("active.example.com missing from served DNS zone: %v", r.Kind)
		}
		if r := served.Lookup(mustName("paused.example.com."), dns.TypeA); r.Kind == dns.Found {
			t.Fatal("disabled RRset paused.example.com leaked into served DNS zone")
		}

		// Technitium JSON import also preserves disabled + comments.
		techJSON := `{"response":{"records":[
			{"name":"tech.example.com","type":"A","ttl":300,"rData":{"ipAddress":"192.0.2.88"},"disabled":true,"comments":"from technitium"}
		]}}`
		x.do(call{
			method: post, path: "/zones/example.com/import", session: admin,
			body: object{"format": "technitium", "content": techJSON},
		}).want(200, "")
		tech := x.do(call{method: get, path: "/zones/example.com/rrsets/tech/A", session: admin}).want(200, "")
		if tech.body["disabled"] != true || tech.body["comment"] != "from technitium" {
			t.Fatalf("technitium rrset metadata = %s", tech.raw)
		}
		if r := x.store.Zones().Find(mustName("example.com."), dns.TypeSOA).Lookup(mustName("tech.example.com."), dns.TypeA); r.Kind == dns.Found {
			t.Fatal("disabled technitium RRset leaked into served DNS zone")
		}

		// Export round-trips ; disabled comment: ... and ; comment: ...
		exp := string(x.do(call{method: get, path: "/zones/example.com/export", session: admin}).want(200, "").raw)
		if !strings.Contains(exp, "; disabled comment: maintenance window") || !strings.Contains(exp, "; comment: live host") {
			t.Fatalf("export did not preserve disabled/comment:\n%s", exp)
		}

		// Clone preserves disabled and comment on target zone.
		x.do(call{
			method: post, path: "/zones/example.com/clone", session: admin,
			body: object{"target": "cloned-meta.example"},
		}).want(201, "")
		clonedPaused := x.do(call{method: get, path: "/zones/cloned-meta.example/rrsets/paused/A", session: admin}).want(200, "")
		if clonedPaused.body["disabled"] != true || clonedPaused.body["comment"] != "maintenance window" {
			t.Fatalf("cloned paused metadata = %s", clonedPaused.raw)
		}
		if r := x.store.Zones().Find(mustName("cloned-meta.example."), dns.TypeSOA).Lookup(mustName("paused.cloned-meta.example."), dns.TypeA); r.Kind == dns.Found {
			t.Fatal("cloned disabled RRset leaked into served DNS zone")
		}
	})

	t.Run("rrset metadata: disabled, comment, expires_at, auto_hints, sync_ptr, weights", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addZone("2.0.192.in-addr.arpa")
		admin := x.signedIn("admin", true, false)

		// Put weighted A records in reverse order with sync_ptr=true and comment + expires_at.
		expAt := time.Now().UTC().Add(2 * time.Hour).Truncate(time.Second)
		x.do(call{
			method: put, path: "/zones/example.com/rrsets/app/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body: object{
				"ttl":        300,
				"records":    []string{"192.0.2.20", "192.0.2.10"},
				"weights":    []int{10, 90},
				"comment":    "canary pool",
				"expires_at": expAt.Format(time.RFC3339),
				"sync_ptr":   true,
			},
		}).want(200, "")
		putRes := x.do(call{method: get, path: "/zones/example.com/rrsets/app/A", session: admin}).want(200, "")

		// Canonical RDATA order sorts 192.0.2.10 before 192.0.2.20; weights MUST align to [90, 10]!
		if got := texts(putRes.body["records"]); len(got) != 2 || got[0] != "192.0.2.10" || got[1] != "192.0.2.20" {
			t.Fatalf("canonical records = %v", got)
		}
		gotWeights := arrayOf(putRes.body["weights"])
		if len(gotWeights) != 2 || gotWeights[0] != 90.0 || gotWeights[1] != 10.0 {
			t.Fatalf("aligned weights = %v, want [90 10]", gotWeights)
		}
		if putRes.body["comment"] != "canary pool" || putRes.body["expires_at"] == nil {
			t.Fatalf("metadata missing: %s", putRes.raw)
		}

		// Verify WeightedPool compiled in snapshot with aligned weights.
		snap := x.store.ServedSnapshot()
		zServed := snap.Zones.Find(mustName("example.com."), dns.TypeSOA)
		pool := snap.WeightedPool(zServed, mustName("app.example.com."), dns.TypeA)
		if pool == nil || pool.Len() != 2 || pool.Candidate(0).Weight != 90 || pool.Candidate(1).Weight != 10 {
			t.Fatalf("compiled WeightedPool mismatch: pool=%+v", pool)
		}

		// Verify sync_ptr created PTR records in 2.0.192.in-addr.arpa.
		ptr10 := x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/10/PTR", session: admin}).want(200, "")
		if got := texts(ptr10.body["records"]); len(got) != 1 || got[0] != "app.example.com." {
			t.Fatalf("sync_ptr 10 PTR = %v", got)
		}

		// Verify sync_ptr skips unseen reverse zones silently (200 OK, PTR untouched) and enforces
		// 403 forbidden for callers that can see the reverse zone without edit permission (Viewer).
		ed := x.signedIn("ed", false, false)
		x.permit("ed", "example.com", auth.Editor)
		edPut := x.do(call{
			method: put, path: "/zones/example.com/rrsets/edge/A", session: ed,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"192.0.2.55"}, "sync_ptr": true},
		}).want(200, "")
		x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/55/PTR", session: admin}).want(404, "not_found")
		x.permit("ed", "2.0.192.in-addr.arpa", auth.Viewer)
		x.do(call{
			method: put, path: "/zones/example.com/rrsets/edge-viewer/A", session: ed,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"192.0.2.56"}, "sync_ptr": true},
		}).want(403, "forbidden")
		// Viewer on the reverse zone is also refused with 403 on removal even when 55/PTR does not exist.
		x.do(call{
			method: post, path: "/zones/example.com/batches", session: ed,
			body: object{"changes": []any{
				object{"op": "delete", "name": "edge", "type": "A", "sync_ptr": true, "version": version(edPut)},
			}},
		}).want(403, "forbidden")

		// Verify auto_hints populates ipv4hint on HTTPS and refreshes when A changes.
		x.do(call{
			method: put, path: "/zones/example.com/rrsets/app/HTTPS", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{`1 . alpn="h2"`}, "auto_hints": true},
		}).want(200, "")
		httpsRes := x.do(call{method: get, path: "/zones/example.com/rrsets/app/HTTPS", session: admin}).want(200, "")
		if httpsRes.body["auto_hints"] != true {
			t.Fatalf("auto_hints not persisted: %s", httpsRes.raw)
		}
		if got := texts(httpsRes.body["records"]); len(got) != 1 || !strings.Contains(got[0], "ipv4hint=192.0.2.10,192.0.2.20") {
			t.Fatalf("auto_hints did not populate ipv4hint: %v", got)
		}

		// Update app/A via batch with sync_ptr and verify HTTPS hint + PTR update atomically.
		appVer := version(x.do(call{method: get, path: "/zones/example.com/rrsets/app/A", session: admin}).want(200, ""))
		x.do(call{
			method: post, path: "/zones/example.com/batches", session: admin,
			body: object{"changes": []any{
				object{"op": "put", "name": "app", "type": "A", "ttl": 300, "records": []string{"192.0.2.30"}, "sync_ptr": true, "version": appVer},
			}},
		}).want(200, "")
		httpsAfter := x.do(call{method: get, path: "/zones/example.com/rrsets/app/HTTPS", session: admin}).want(200, "")
		if got := texts(httpsAfter.body["records"]); len(got) != 1 || !strings.Contains(got[0], "ipv4hint=192.0.2.30") {
			t.Fatalf("HTTPS auto_hints not refreshed on A update: %v", got)
		}
		x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/30/PTR", session: admin}).want(200, "")
		x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/10/PTR", session: admin}).want(404, "not_found")

		// Reject weights count mismatch and disabling apex SOA.
		x.do(call{
			method: put, path: "/zones/example.com/rrsets/badw/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"192.0.2.1"}, "weights": []int{1, 2}},
		}).want(422, "invalid_request")
		soaVer := version(x.do(call{method: get, path: "/zones/example.com/rrsets/@/SOA", session: admin}).want(200, ""))
		x.do(call{
			method: put, path: "/zones/example.com/rrsets/@/SOA", session: admin, ifMatch: soaVer,
			body: object{"ttl": 3600, "records": []string{"ns1.example.com. hostmaster.example.com. 1 3600 600 86400 300"}, "disabled": true},
		}).want(422, "invalid_request")
	})

	t.Run("zone options: disabled, alias_of, template, auto_ptr and DNSSEC mutual exclusion", func(t *testing.T) {
		x := newTester(t)
		x.addZone("base.example")
		x.addZone("brand.example")
		x.addZone("2.0.192.in-addr.arpa")
		x.put("base.example", "www", "A", "192.0.2.42")
		admin := x.signedIn("admin", true, false)

		// Set disabled=true on base.example, then test template inheritance on tpl-child.example.
		x.addZone("tpl-child.example")
		vBase := version(x.do(call{method: get, path: "/zones/base.example", session: admin}).want(200, ""))
		opt1 := x.do(call{
			method: put, path: "/zones/base.example/options", session: admin, ifMatch: vBase,
			body: object{"disabled": true},
		}).want(200, "")
		if opt1.body["disabled"] != true {
			t.Fatalf("base options = %s", opt1.raw)
		}
		if x.store.Zones().Find(mustName("base.example."), dns.TypeSOA) != nil {
			t.Fatal("disabled zone base.example still served in DNS snapshot")
		}

		// Re-enable base.example, point brand.example alias_of=base.example and tpl-child.example template=base.example.
		vBase2 := version(opt1)
		x.do(call{
			method: put, path: "/zones/base.example/options", session: admin, ifMatch: vBase2,
			body: object{"disabled": false},
		}).want(200, "")
		vChild := version(x.do(call{method: get, path: "/zones/tpl-child.example", session: admin}).want(200, ""))
		optChild := x.do(call{
			method: put, path: "/zones/tpl-child.example/options", session: admin, ifMatch: vChild,
			body: object{"template": "base.example"},
		}).want(200, "")
		if optChild.body["template"] != "base.example" {
			t.Fatalf("tpl-child template = %s", optChild.raw)
		}
		if r := x.store.Zones().Find(mustName("tpl-child.example."), dns.TypeSOA).Lookup(mustName("www.tpl-child.example."), dns.TypeA); r.Kind != dns.Found {
			t.Fatalf("template child zone did not inherit www from base.example: %v", r.Kind)
		}
		vBrand := version(x.do(call{method: get, path: "/zones/brand.example", session: admin}).want(200, ""))
		optBrand := x.do(call{
			method: put, path: "/zones/brand.example/options", session: admin, ifMatch: vBrand,
			body: object{"alias_of": "base.example"},
		}).want(200, "")
		if optBrand.body["alias_of"] != "base.example" {
			t.Fatalf("brand alias_of = %s", optBrand.raw)
		}
		if r := x.store.Zones().Find(mustName("brand.example."), dns.TypeSOA).Lookup(mustName("www.brand.example."), dns.TypeA); r.Kind != dns.Found {
			t.Fatalf("alias zone brand.example did not materialize www from base.example: %v", r.Kind)
		}

		// Cycle detection: pointing base.example -> brand.example must fail 422!
		vBase3 := version(x.do(call{method: get, path: "/zones/base.example", session: admin}).want(200, ""))
		x.do(call{
			method: put, path: "/zones/base.example/options", session: admin, ifMatch: vBase3,
			body: object{"alias_of": "brand.example"},
		}).want(422, "invalid_request")

		// Auto-PTR on unsigned reverse zone succeeds, refuses forward zone, and refuses DNSSEC enable.
		vRev := version(x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa", session: admin}).want(200, ""))
		optRev := x.do(call{
			method: put, path: "/zones/2.0.192.in-addr.arpa/options", session: admin, ifMatch: vRev,
			body: object{"auto_ptr": object{"enabled": true, "suffix": "isp.example", "prefix": "host-", "separator": "-", "ttl": 600}},
		}).want(200, "")
		ap := objectOf(optRev.body["auto_ptr"])
		if ap["enabled"] != true || ap["suffix"] != "isp.example" || ap["prefix"] != "host-" {
			t.Fatalf("auto_ptr view = %s", optRev.raw)
		}
		if x.store.ServedSnapshot().AutoPTR(mustName("2.0.192.in-addr.arpa.")) == nil {
			t.Fatal("AutoPTR not compiled into served snapshot")
		}
		// Forward zone rejects auto_ptr.
		x.do(call{
			method: put, path: "/zones/base.example/options", session: admin, ifMatch: vBase3,
			body: object{"auto_ptr": object{"enabled": true, "suffix": "isp.example"}},
		}).want(422, "invalid_request")
		// Enabling DNSSEC on a zone with auto_ptr now succeeds under D-0072, keeping AutoPTR active!
		dnssecVer := version(x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/dnssec", session: admin}).want(200, ""))
		x.do(call{
			method: post, path: "/zones/2.0.192.in-addr.arpa/dnssec/enable", session: admin,
			ifMatch: dnssecVer,
			body:    object{"denial": "nsec"},
		}).want(200, "")
		if x.store.ServedSnapshot().AutoPTR(mustName("2.0.192.in-addr.arpa.")) == nil {
			t.Fatal("AutoPTR must remain compiled into served snapshot alongside DNSSEC (D-0072)")
		}
	})

	t.Run("review regressions: editor import with meta, empty expires_at, CNAME weights, alias pagination, cross-zone sync_ptr filter", func(t *testing.T) {
		x := newTester(t)
		x.addZone("example.com")
		x.addZone("alias.example")
		x.addZone("2.0.192.in-addr.arpa")
		admin := x.signedIn("admin", true, false)
		ed := x.signedIn("ed-imp", false, false)
		x.permit("ed-imp", "example.com", auth.Editor)

		// 1. Editor (non-admin) imports disabled + comment records cleanly (200, NOT 403!).
		bind := "$ORIGIN example.com.\nedrec 300 IN A 192.0.2.70 ; disabled comment: editor note\n"
		x.do(call{
			method: post, path: "/zones/example.com/import", session: ed,
			body: object{"format": "bind", "content": bind},
		}).want(200, "")
		gotEd := x.do(call{method: get, path: "/zones/example.com/rrsets/edrec/A", session: ed}).want(200, "")
		if gotEd.body["disabled"] != true || gotEd.body["comment"] != "editor note" {
			t.Fatalf("editor imported metadata = %s", gotEd.raw)
		}

		// 2. Import rejects comments exceeding maxCommentLen (500 bytes).
		hugeComment := "$ORIGIN example.com.\nbigc 300 IN A 192.0.2.71 ; comment: " + strings.Repeat("x", 501) + "\n"
		x.do(call{
			method: post, path: "/zones/example.com/import", session: ed,
			body: object{"format": "bind", "content": hugeComment},
		}).want(422, "invalid_request")

		// 3. Empty string and zero-time expires_at rejected with 422 (NOT silently cleared with 200).
		for _, badExp := range []string{"", "0001-01-01T00:00:00Z", "0001-01-01T00:00:00.000Z"} {
			x.do(call{
				method: put, path: "/zones/example.com/rrsets/badexp/A", session: admin,
				header: http.Header{"If-None-Match": {"*"}},
				body:   object{"ttl": 300, "records": []string{"192.0.2.72"}, "expires_at": badExp},
			}).want(422, "invalid_request")
		}

		// 4. Weights on CNAME rejected with 422.
		x.do(call{
			method: put, path: "/zones/example.com/rrsets/badcn/CNAME", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"target.example.net."}, "weights": []int{10}},
		}).want(422, "invalid_request")

		// 5. sync_ptr EditResult.changes MUST NOT leak reverse-zone PTR items into example.com response!
		syncRes := x.do(call{
			method: put, path: "/zones/example.com/rrsets/host/A", session: admin,
			header: http.Header{"If-None-Match": {"*"}},
			body:   object{"ttl": 300, "records": []string{"192.0.2.73"}, "sync_ptr": true},
		}).want(200, "")
		for _, rawCh := range arrayOf(syncRes.body["changes"]) {
			ch := objectOf(rawCh)
			if ch["type"] == "PTR" {
				t.Fatalf("cross-zone PTR leaked into EditResult.changes: %s", syncRes.raw)
			}
		}

		// 6. Alias zone rrset_count and GET /rrsets?limit=1 reflect ONLY own SQLite RRsets (no empty cursor pages!).
		x.put("example.com", "a1", "A", "192.0.2.1")
		x.put("example.com", "a2", "A", "192.0.2.2")
		x.put("example.com", "a3", "A", "192.0.2.3")
		x.put("alias.example", "own", "A", "192.0.2.99")
		vAlias := version(x.do(call{method: get, path: "/zones/alias.example", session: admin}).want(200, ""))
		aliasZ := x.do(call{
			method: put, path: "/zones/alias.example/options", session: admin, ifMatch: vAlias,
			body: object{"alias_of": "example.com"},
		}).want(200, "")
		// alias.example has 3 own RRsets (@ SOA, @ NS, own A), NOT example.com's records!
		if aliasZ.body["rrset_count"] != 3.0 {
			t.Fatalf("alias rrset_count = %v, want 3", aliasZ.body["rrset_count"])
		}
		// Paginate with limit=1 and verify every page has 1 item and own A is visible!
		cursor := ""
		seenOwn := false
		for pageNum := range 10 {
			path := "/zones/alias.example/rrsets?limit=1"
			if cursor != "" {
				path += "&cursor=" + cursor
			}
			pg := x.do(call{method: get, path: path, session: admin}).want(200, "")
			items := arrayOf(pg.body["items"])
			if len(items) == 0 && pg.body["next_cursor"] != nil {
				t.Fatalf("page %d returned empty items with non-null next_cursor: %s", pageNum, pg.raw)
			}
			for _, it := range items {
				if objectOf(it)["name"] == "own" {
					seenOwn = true
				}
			}
			if pg.body["next_cursor"] == nil {
				break
			}
			cursor, _ = pg.body["next_cursor"].(string)
		}
		if !seenOwn {
			t.Fatal("alias zone own RRset disappeared from GET /rrsets")
		}

		// 7. Setting alias_of + template + auto_ptr attributes error to alias_of (not auto_ptr).
		vRev := version(x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa", session: admin}).want(200, ""))
		badOpt := x.do(call{
			method: put, path: "/zones/2.0.192.in-addr.arpa/options", session: admin, ifMatch: vRev,
			body: object{"alias_of": "example.com", "template": "alias.example", "auto_ptr": nil},
		}).want(422, "invalid_request")
		if gotField := objectOf(arrayOf(badOpt.body["errors"])[0])["field"]; gotField != "alias_of" {
			t.Fatalf("mutual exclusion error field = %v, want alias_of", gotField)
		}
	})
}

func mustErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAudit026CrossZoneAliasTemplateIsolation(t *testing.T) {
	x := newTester(t)
	x.addZone("attacker.example")
	x.addZone("victim.example")
	x.addZone("shared.example")
	x.addZone("disabled.example")
	x.put("attacker.example", "own", "A", "192.0.2.1")
	x.put("victim.example", "secret", "A", "192.0.2.99")
	x.put("shared.example", "pub", "A", "192.0.2.50")
	x.put("disabled.example", "hidden", "A", "192.0.2.88")

	admin := x.signedIn("admin", true, false)

	// Create catalog, secondary, and secondary_catalog zones for target-kind rejection tests.
	x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{
			"names":       []string{"cat.example"},
			"kind":        "catalog",
			"nameservers": []string{"ns1.example.net."},
			"contact":     "hostmaster.example.net.",
		},
	}).want(201, "")
	x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{
			"names":    []string{"sec.example"},
			"kind":     "secondary",
			"transfer": object{"primaries": []any{object{"address": "192.0.2.10", "port": 53, "transport": "tcp"}}},
		},
	}).want(201, "")
	x.do(call{
		method: post, path: "/zones", session: admin,
		body: object{
			"names":    []string{"seccat.example"},
			"kind":     "secondary_catalog",
			"transfer": object{"primaries": []any{object{"address": "192.0.2.10", "port": 53, "transport": "tcp"}}},
		},
	}).want(201, "")

	// Disable disabled.example.
	vDis := version(x.do(call{method: get, path: "/zones/disabled.example", session: admin}).want(200, ""))
	x.do(call{
		method: put, path: "/zones/disabled.example/options", session: admin, ifMatch: vDis,
		body: object{"disabled": true},
	}).want(200, "")

	makeAdminToken := func(name string, zones []string) string {
		t.Helper()
		res := x.do(call{
			method:  post,
			path:    "/tokens",
			session: admin,
			body:    object{"name": name, "role": "administrator", "zones": zones, "acme_only": false, "acme_name": nil, "expires_at": nil},
		}).want(201, "")
		return res.text("secret")
	}

	restrictedTok := makeAdminToken("attacker-only", []string{"attacker.example"})
	twoZoneTok := makeAdminToken("attacker-and-shared", []string{"attacker.example", "shared.example"})
	badTargetsTok := makeAdminToken("attacker-and-bad-targets", []string{"attacker.example", "disabled.example", "cat.example", "sec.example", "seccat.example"})

	vAttacker := version(x.do(call{method: get, path: "/zones/attacker.example", token: restrictedTok}).want(200, ""))

	// 1. Restricted admin token targeting out-of-scope zones (existing, uppercase, disabled, catalog,
	// secondary, or nonexistent) MUST receive identical 404 not_found without leaking existence or state.
	var wantDetail string
	for _, tc := range []struct {
		name string
		body object
	}{
		{"alias_of existing victim", object{"alias_of": "victim.example"}},
		{"alias_of uppercase victim with dot", object{"alias_of": "VICTIM.EXAMPLE."}},
		{"template existing victim", object{"template": "victim.example"}},
		{"alias_of nonexistent", object{"alias_of": "does-not-exist.example"}},
		{"template nonexistent", object{"template": "does-not-exist.example"}},
		{"alias_of out-of-scope disabled", object{"alias_of": "disabled.example"}},
		{"template out-of-scope catalog", object{"template": "cat.example"}},
		{"alias_of out-of-scope secondary", object{"alias_of": "sec.example"}},
	} {
		rep := x.do(call{
			method: put, path: "/zones/attacker.example/options", token: restrictedTok, ifMatch: vAttacker,
			body: tc.body,
		}).want(404, "not_found")
		detail := rep.text("detail")
		if wantDetail == "" {
			wantDetail = detail
		} else if detail != wantDetail {
			t.Errorf("%s: detail %q != %q (oracle leak)", tc.name, detail, wantDetail)
		}
	}

	// Verify attacker.example was NOT mutated and zero victim records materialized into DNS/AXFR snapshot.
	gotAttacker := x.do(call{method: get, path: "/zones/attacker.example", token: restrictedTok}).want(200, "")
	if version(gotAttacker) != vAttacker || gotAttacker.body["alias_of"] != nil || gotAttacker.body["template"] != nil {
		t.Fatalf("attacker.example unexpectedly modified: %s", gotAttacker.raw)
	}
	attServed := x.store.Zones().Find(mustName("attacker.example."), dns.TypeA)
	if r := attServed.Lookup(mustName("secret.attacker.example."), dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("victim record leaked into attacker.example served zone: %v", r.Kind)
	}
	if r := attServed.Lookup(mustName("own.attacker.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("attacker.example own record missing: %v", r.Kind)
	}

	// 2. Restricted admin token WITH access to BOTH attacker.example and shared.example retains full F11 functionality.
	optAlias := x.do(call{
		method: put, path: "/zones/attacker.example/options", token: twoZoneTok, ifMatch: vAttacker,
		body: object{"alias_of": "shared.example"},
	}).want(200, "")
	if optAlias.body["alias_of"] != "shared.example" {
		t.Fatalf("two-zone alias_of = %s", optAlias.raw)
	}
	if r := x.store.Zones().Find(mustName("attacker.example."), dns.TypeA).Lookup(mustName("pub.attacker.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("two-zone alias did not materialize pub.shared.example: %v", r.Kind)
	}

	// Switch to template with twoZoneTok.
	optTpl := x.do(call{
		method: put, path: "/zones/attacker.example/options", token: twoZoneTok, ifMatch: version(optAlias),
		body: object{"alias_of": nil, "template": "shared.example"},
	}).want(200, "")
	if optTpl.body["template"] != "shared.example" || optTpl.body["alias_of"] != nil {
		t.Fatalf("two-zone template = %s", optTpl.raw)
	}
	attTplServed := x.store.Zones().Find(mustName("attacker.example."), dns.TypeA)
	if r := attTplServed.Lookup(mustName("pub.attacker.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("two-zone template missing inherited pub: %v", r.Kind)
	}
	if r := attTplServed.Lookup(mustName("own.attacker.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("two-zone template dropped own record: %v", r.Kind)
	}

	// While attacker.example points to shared.example, restrictedTok (access only to attacker.example)
	// can still update unrelated options and clear template, but cannot re-set shared.example.
	optConfine := x.do(call{
		method: put, path: "/zones/attacker.example/options", token: restrictedTok, ifMatch: version(optTpl),
		body: object{"confine_to_zone": true},
	}).want(200, "")
	optClear := x.do(call{
		method: put, path: "/zones/attacker.example/options", token: restrictedTok, ifMatch: version(optConfine),
		body: object{"template": nil},
	}).want(200, "")
	if optClear.body["template"] != nil {
		t.Fatalf("restricted token could not clear template: %s", optClear.raw)
	}
	x.do(call{
		method: put, path: "/zones/attacker.example/options", token: restrictedTok, ifMatch: version(optClear),
		body: object{"template": "shared.example"},
	}).want(404, "not_found")

	// 3. Callers WITH access to disabled / catalog / secondary / secondary_catalog targets receive 422 invalid_request;
	// global admin targeting a nonexistent zone receives 404 not_found.
	vNow := version(optClear)
	for _, target := range []string{"disabled.example", "cat.example", "sec.example", "seccat.example"} {
		for _, field := range []string{"alias_of", "template"} {
			bad := x.do(call{
				method: put, path: "/zones/attacker.example/options", token: badTargetsTok, ifMatch: vNow,
				body: object{field: target},
			}).want(422, "invalid_request")
			if gotField := objectOf(arrayOf(bad.body["errors"])[0])["field"]; gotField != field {
				t.Errorf("%s=%s: error field = %v, want %s", field, target, gotField, field)
			}
		}
	}
	x.do(call{
		method: put, path: "/zones/attacker.example/options", session: admin, ifMatch: vNow,
		body: object{"alias_of": "does-not-exist.example"},
	}).want(404, "not_found")
	x.do(call{
		method: put, path: "/zones/attacker.example/options", session: admin, ifMatch: vNow,
		body: object{"template": "does-not-exist.example"},
	}).want(404, "not_found")

	// 4. When an active primary target is later disabled, dependent alias_of zone immediately stops
	// materializing its records and resumes when re-enabled; template cycle with alias_of:null attributes to template.
	optAlias2 := x.do(call{
		method: put, path: "/zones/attacker.example/options", session: admin, ifMatch: vNow,
		body: object{"alias_of": "shared.example"},
	}).want(200, "")
	vShared := version(x.do(call{method: get, path: "/zones/shared.example", session: admin}).want(200, ""))
	// Template cycle check with alias_of: null + template: "attacker.example" (matches Web UI payload).
	cycErr := x.do(call{
		method: put, path: "/zones/shared.example/options", session: admin, ifMatch: vShared,
		body: object{"alias_of": nil, "template": "attacker.example"},
	}).want(422, "invalid_request")
	if gotField := objectOf(arrayOf(cycErr.body["errors"])[0])["field"]; gotField != "template" {
		t.Fatalf("template cycle error field = %v, want template", gotField)
	}

	sharedDis := x.do(call{
		method: put, path: "/zones/shared.example/options", session: admin, ifMatch: vShared,
		body: object{"disabled": true},
	}).want(200, "")
	if r := x.store.Zones().Find(mustName("attacker.example."), dns.TypeA).Lookup(mustName("pub.attacker.example."), dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("alias zone still materialized disabled target record: %v", r.Kind)
	}
	// Updating unrelated options on attacker.example still works while its target is disabled.
	x.do(call{
		method: put, path: "/zones/attacker.example/options", session: admin, ifMatch: version(optAlias2),
		body: object{"confine_to_zone": false},
	}).want(200, "")
	// Re-enabling shared.example re-materializes attacker.example immediately.
	x.do(call{
		method: put, path: "/zones/shared.example/options", session: admin, ifMatch: version(sharedDis),
		body: object{"disabled": false},
	}).want(200, "")
	if r := x.store.Zones().Find(mustName("attacker.example."), dns.TypeA).Lookup(mustName("pub.attacker.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("alias zone did not re-materialize after target re-enabled: %v", r.Kind)
	}

	// 5. Transitive chain permission enforcement (A -> B -> C) and cycle-oracle prevention.
	x.addZone("chain-a.example")
	x.addZone("chain-b.example")
	x.addZone("chain-c.example")
	x.put("chain-c.example", "deepsecret", "A", "192.0.2.210")

	vChainB := version(x.do(call{method: get, path: "/zones/chain-b.example", session: admin}).want(200, ""))
	bAlias := x.do(call{
		method: put, path: "/zones/chain-b.example/options", session: admin, ifMatch: vChainB,
		body: object{"alias_of": "chain-c.example"},
	}).want(200, "")

	abTok := makeAdminToken("chain-a-and-b", []string{"chain-a.example", "chain-b.example"})
	abcTok := makeAdminToken("chain-a-b-c", []string{"chain-a.example", "chain-b.example", "chain-c.example"})
	vChainA := version(x.do(call{method: get, path: "/zones/chain-a.example", token: abTok}).want(200, ""))

	// (a) Token scoped to [A, B] MUST get 404 not_found when B -> C (C active, out of scope).
	for _, field := range []string{"alias_of", "template"} {
		x.do(call{
			method: put, path: "/zones/chain-a.example/options", token: abTok, ifMatch: vChainA,
			body: object{field: "chain-b.example"},
		}).want(404, "not_found")
	}
	if r := x.store.Zones().Find(mustName("chain-a.example."), dns.TypeA).Lookup(mustName("deepsecret.chain-a.example."), dns.TypeA); r.Kind != dns.NoName {
		t.Fatalf("transitive secret leaked into chain-a.example: %v", r.Kind)
	}

	// (b) Same when C is disabled: MUST still return 404 not_found (no state oracle on out-of-scope C).
	vChainC := version(x.do(call{method: get, path: "/zones/chain-c.example", session: admin}).want(200, ""))
	cDis := x.do(call{
		method: put, path: "/zones/chain-c.example/options", session: admin, ifMatch: vChainC,
		body: object{"disabled": true},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/chain-a.example/options", token: abTok, ifMatch: vChainA,
		body: object{"alias_of": "chain-b.example"},
	}).want(404, "not_found")
	cEn := x.do(call{
		method: put, path: "/zones/chain-c.example/options", session: admin, ifMatch: version(cDis),
		body: object{"disabled": false},
	}).want(200, "")

	// (c) Cycle oracle on out-of-scope C: B -> C -> A.
	// Token scoped to [A, B] MUST receive 404 not_found (NOT 422!), while token scoped to [A, B, C] receives 422!
	cToA := x.do(call{
		method: put, path: "/zones/chain-c.example/options", session: admin, ifMatch: version(cEn),
		body: object{"alias_of": "chain-a.example"},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/chain-a.example/options", token: abTok, ifMatch: vChainA,
		body: object{"alias_of": "chain-b.example"},
	}).want(404, "not_found")
	x.do(call{
		method: put, path: "/zones/chain-a.example/options", token: abcTok, ifMatch: vChainA,
		body: object{"alias_of": "chain-b.example"},
	}).want(422, "invalid_request")

	// (d) Break C -> A and verify mixed template hop (B template -> C) is also blocked for abTok.
	x.do(call{
		method: put, path: "/zones/chain-c.example/options", session: admin, ifMatch: version(cToA),
		body: object{"alias_of": nil},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/chain-b.example/options", session: admin, ifMatch: version(bAlias),
		body: object{"alias_of": nil, "template": "chain-c.example"},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/chain-a.example/options", token: abTok, ifMatch: vChainA,
		body: object{"alias_of": "chain-b.example"},
	}).want(404, "not_found")

	// (e) Token with access to [A, B, C] succeeds and materializes deepsecret through the chain!
	x.do(call{
		method: put, path: "/zones/chain-a.example/options", token: abcTok, ifMatch: vChainA,
		body: object{"alias_of": "chain-b.example"},
	}).want(200, "")
	if r := x.store.Zones().Find(mustName("chain-a.example."), dns.TypeA).Lookup(mustName("deepsecret.chain-a.example."), dns.TypeA); r.Kind != dns.Found {
		t.Fatalf("authorized 3-zone chain did not materialize deepsecret: %v", r.Kind)
	}
}

// TestAudit035APIZoneVersionAnd1000ImportAndBatch verifies API-level invariants of task 035:
// (1) editing RRsets with disabled/comment/expires_at/weights does not mutate Zone.version
//
//	(no spurious 412 version_conflict on PUT /options, /query-log, /ecs, /transfer, DELETE);
//
// (2) POST /zones/{zone}/batch with exact 1,000 annotated RRsets succeeds;
// (3) POST /zones/{zone}/import with exact 1,000 annotated RRsets succeeds;
// (4) POST /zones/{zone}/clone preserves per-RRset metadata without polluting KindZone.
func TestAudit035APIZoneVersionAnd1000ImportAndBatch(t *testing.T) {
	x := newTester(t)
	x.addZone("meta-api.example")
	admin := x.signedIn("admin", true, false)

	// 1. Record Zone.version before any RRset metadata edits.
	zBefore := x.do(call{method: get, path: "/zones/meta-api.example", session: admin}).want(200, "")
	v0 := version(zBefore)

	// Create and update RRsets with disabled, comment, expires_at, weights.
	x.do(call{
		method: put, path: "/zones/meta-api.example/rrsets/app/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body: object{
			"ttl":        300,
			"records":    []string{"192.0.2.1", "192.0.2.2"},
			"disabled":   true,
			"comment":    "maint",
			"expires_at": "2030-01-01T00:00:00Z",
			"weights":    []int{2, 8},
		},
	}).want(200, "")

	zAfter := x.do(call{method: get, path: "/zones/meta-api.example", session: admin}).want(200, "")
	if version(zAfter) != v0 {
		t.Fatalf("Zone.version changed after annotated RRset edit: got %s, want %s", version(zAfter), v0)
	}
	// PUT /options using original If-Match v0 MUST succeed (no spurious 412 version_conflict).
	optRes := x.do(call{
		method: put, path: "/zones/meta-api.example/options", session: admin, ifMatch: v0,
		body: object{"disabled": false},
	}).want(200, "")
	v1 := version(optRes)

	// Clone zone preserves RRsetMeta on cloned RRsets without writing rrset_meta to KindZone.
	x.do(call{
		method: post, path: "/zones/meta-api.example/clone", session: admin,
		body: object{"target": "cloned-meta.example"},
	}).want(201, "")
	clonedApp := x.do(call{method: get, path: "/zones/cloned-meta.example/rrsets/app/A", session: admin}).want(200, "")
	if clonedApp.body["disabled"] != true || clonedApp.body["comment"] != "maint" {
		t.Fatalf("cloned RRset lost metadata: %s", clonedApp.raw)
	}
	zCloned, err := x.store.Item(t.Context(), store.ZoneKey(mustName("cloned-meta.example.")))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(zCloned.Value.Data), "rrset_meta") {
		t.Fatalf("cloned KindZone unexpectedly contains rrset_meta: %s", zCloned.Value.Data)
	}

	// 2. POST /zones/{zone}/batch with exact 1,000 RRsets carrying comment & disabled succeeds.
	x.addZone("batch1000.example")
	vBatchZone := version(x.do(call{method: get, path: "/zones/batch1000.example", session: admin}).want(200, ""))
	changes := make([]any, store.MaxBatchItems)
	for i := range store.MaxBatchItems {
		changes[i] = object{
			"op":       "put",
			"name":     fmt.Sprintf("b%04d", i),
			"type":     "A",
			"version":  nil,
			"ttl":      300,
			"records":  []string{fmt.Sprintf("192.0.%d.%d", i/250+1, i%250+1)},
			"comment":  "batch-note",
			"disabled": i%20 == 0,
		}
	}
	x.do(call{
		method: post, path: "/zones/batch1000.example/batches", session: admin,
		body: object{"changes": changes},
	}).want(200, "")
	if gotV := version(x.do(call{method: get, path: "/zones/batch1000.example", session: admin}).want(200, "")); gotV != vBatchZone {
		t.Fatalf("batch1000 mutated Zone.version: got %s, want %s", gotV, vBatchZone)
	}

	// 3. POST /zones/{zone}/import with exact 1,000 annotated records succeeds (no 1001 off-by-one).
	x.addZone("import1000.example")
	vImpZone := version(x.do(call{method: get, path: "/zones/import1000.example", session: admin}).want(200, ""))
	var bind strings.Builder
	bind.WriteString("$ORIGIN import1000.example.\n")
	for i := range store.MaxBatchItems {
		if i%25 == 0 {
			fmt.Fprintf(&bind, "h%04d 300 IN A 198.51.%d.%d ; disabled comment: note-%d\n", i, i/250+1, i%250+1, i)
		} else {
			fmt.Fprintf(&bind, "h%04d 300 IN A 198.51.%d.%d ; note-%d\n", i, i/250+1, i%250+1, i)
		}
	}
	imp := x.do(call{
		method: post, path: "/zones/import1000.example/import", session: admin,
		body: object{"format": "bind", "content": bind.String()},
	}).want(200, "")
	if imp.body["imported"] != float64(store.MaxBatchItems) {
		t.Fatalf("import1000 imported = %v, want %d", imp.body["imported"], store.MaxBatchItems)
	}
	h0 := x.do(call{method: get, path: "/zones/import1000.example/rrsets/h0000/A", session: admin}).want(200, "")
	if h0.body["disabled"] != true || h0.body["comment"] != "note-0" {
		t.Fatalf("imported h0000 meta = %s, want disabled=true comment=note-0", h0.raw)
	}
	if gotV := version(x.do(call{method: get, path: "/zones/import1000.example", session: admin}).want(200, "")); gotV != vImpZone {
		t.Fatalf("import1000 mutated Zone.version: got %s, want %s", gotV, vImpZone)
	}
	// Verify PUT /query-log and PUT /ecs on meta-api.example with unchanged Zone.version succeed too.
	qlRes := x.do(call{
		method: put, path: "/zones/meta-api.example/query-log", session: admin, ifMatch: v1,
		body: object{"enabled": true, "hours": nil},
	}).want(200, "")
	v2 := version(qlRes)
	// Edit RRset again, then verify PUT /ecs with v2 still succeeds without 412.
	appCur := x.do(call{method: get, path: "/zones/meta-api.example/rrsets/app/A", session: admin}).want(200, "")
	x.do(call{
		method: put, path: "/zones/meta-api.example/rrsets/app/A", session: admin, ifMatch: version(appCur),
		body: object{"ttl": 300, "records": []string{"192.0.2.1", "192.0.2.2"}, "comment": "updated-again"},
	}).want(200, "")
	x.do(call{
		method: put, path: "/zones/meta-api.example/ecs", session: admin, ifMatch: v2,
		body: object{"enabled": true},
	}).want(200, "")
}

func TestAudit062TemplateCNAMEAndCrossZoneIsolation(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	// 1. Create tpl.example, child.example (template -> tpl.example), and child2.example (alias_of -> tpl.example).
	x.addZone("tpl.example")
	x.addZone("child.example")
	x.addZone("child2.example")

	// Give child.example own www CNAME, app A, and apex MX pointing to mail.child.example.
	x.put("child.example", "www", "CNAME", "own.example.net.")
	x.put("child.example", "app", "A", "192.0.2.55")
	x.put("child.example", "@", "MX", "10 mail.child.example.")

	// Give child2.example apex NS ns1.child2.example. (so adding ns1 CNAME in tpl triggers ErrTargetAlias in child2).
	ns2Ver := version(x.do(call{method: get, path: "/zones/child2.example/rrsets/@/NS", session: admin}).want(200, ""))
	x.do(call{
		method: put, path: "/zones/child2.example/rrsets/@/NS", session: admin, ifMatch: ns2Ver,
		body: object{"ttl": 3600, "records": []string{"ns1.child2.example."}},
	}).want(200, "")

	// Link child -> tpl (template) and child2 -> tpl (alias_of).
	vChild := version(x.do(call{method: get, path: "/zones/child.example", session: admin}).want(200, ""))
	x.do(call{
		method: put, path: "/zones/child.example/options", session: admin, ifMatch: vChild,
		body: object{"template": "tpl.example"},
	}).want(200, "")
	vChild2 := version(x.do(call{method: get, path: "/zones/child2.example", session: admin}).want(200, ""))
	x.do(call{
		method: put, path: "/zones/child2.example/options", session: admin, ifMatch: vChild2,
		body: object{"alias_of": "tpl.example"},
	}).want(200, "")

	// 2. Scoped Editor with access ONLY to tpl.example (no permission on child.example or child2.example).
	tplEd := x.signedIn("tpl-editor", false, false)
	x.permit("tpl-editor", "tpl.example", auth.Editor)

	assertNoChildLeak := func(label string, raw []byte) {
		t.Helper()
		low := strings.ToLower(string(raw))
		if strings.Contains(low, "child") {
			t.Fatalf("%s leaked dependent zone name: %s", label, raw)
		}
	}

	batchBody := object{
		"changes": []any{
			object{"op": "put", "name": "www", "type": "A", "ttl": 300, "records": []string{"192.0.2.10"}, "version": nil},
			object{"op": "put", "name": "www", "type": "TXT", "ttl": 300, "records": []string{`"from-tpl"`}, "version": nil},
			object{"op": "put", "name": "app", "type": "CNAME", "ttl": 300, "records": []string{"hijack.example.net."}, "version": nil},
			object{"op": "put", "name": "mail", "type": "CNAME", "ttl": 300, "records": []string{"mail-alias.example.net."}, "version": nil},
			object{"op": "put", "name": "ns1", "type": "CNAME", "ttl": 300, "records": []string{"ns1-alias.example.net."}, "version": nil},
			object{"op": "put", "name": "_acme-challenge", "type": "TXT", "ttl": 60, "records": []string{`"acme-token-062"`}, "version": nil},
		},
	}

	// Dry-run batch on tpl.example MUST succeed with 200 OK, zero problems/warnings, and zero occurrences of "child".
	dryBatch := x.do(call{
		method: post, path: "/zones/tpl.example/batches?dry_run=true", session: tplEd,
		body: batchBody,
	}).want(200, "")
	assertNoChildLeak("dry_run batch", dryBatch.raw)
	if len(arrayOf(dryBatch.body["problems"])) != 0 || len(arrayOf(dryBatch.body["warnings"])) != 0 {
		t.Fatalf("dry_run batch had unexpected problems/warnings: %s", dryBatch.raw)
	}

	// Real batch commit on tpl.example MUST succeed with 200 OK and zero occurrences of "child".
	realBatch := x.do(call{
		method: post, path: "/zones/tpl.example/batches", session: tplEd,
		body: batchBody,
	}).want(200, "")
	assertNoChildLeak("real batch", realBatch.raw)
	if len(arrayOf(realBatch.body["warnings"])) != 0 {
		t.Fatalf("real batch leaked warnings: %s", realBatch.raw)
	}

	// Single PUT on tpl.example also succeeds without leaking dependent zone names.
	realPut := x.do(call{
		method: put, path: "/zones/tpl.example/rrsets/_acme-challenge.sub/TXT", session: tplEd,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 60, "records": []string{`"challenge-sub"`}},
	}).want(200, "")
	assertNoChildLeak("real put", realPut.raw)

	// Verify served DNS zones: child.example preserves own www CNAME (no ErrCNAMEAlone) and own app A (not hijacked).
	childServed := x.store.Zones().Find(mustName("child.example."), dns.TypeSOA)
	if childServed == nil {
		t.Fatal("child.example missing from served snapshot")
	}
	if _, ok := childServed.FindSet(mustName("www.child.example."), dns.TypeCNAME); !ok {
		t.Fatal("child.example lost own www CNAME")
	}
	if _, ok := childServed.FindSet(mustName("www.child.example."), dns.TypeA); ok {
		t.Fatal("child.example merged tpl www A alongside own www CNAME")
	}
	if _, ok := childServed.FindSet(mustName("app.child.example."), dns.TypeCNAME); ok {
		t.Fatal("child.example merged tpl app CNAME alongside own app A")
	}
	if r := childServed.Lookup(mustName("app.child.example."), dns.TypeA); r.Kind != dns.Found || r.Set.Type != dns.TypeA {
		t.Fatalf("child.example app A lookup hijacked or missing: kind=%v type=%v", r.Kind, r.Set.Type)
	}
	for _, p := range x.store.Problems(store.ZoneKey(mustName("child.example."))) {
		if errors.Is(p.Err, dns.ErrCNAMEAlone) {
			t.Fatalf("child.example has unexpected ErrCNAMEAlone: %v", p)
		}
	}

	// Import into tpl.example (dry_run and commit) also succeeds without leaking dependent zone names.
	impDry := x.do(call{
		method: post, path: "/zones/tpl.example/import?dry_run=true", session: tplEd,
		body: object{"format": "bind", "content": "$ORIGIN tpl.example.\nextra 300 IN A 192.0.2.77\n"},
	}).want(200, "")
	assertNoChildLeak("dry_run import", impDry.raw)
	impReal := x.do(call{
		method: post, path: "/zones/tpl.example/import", session: tplEd,
		body: object{"format": "bind", "content": "$ORIGIN tpl.example.\nextra 300 IN A 192.0.2.77\n"},
	}).want(200, "")
	assertNoChildLeak("real import", impReal.raw)

	// 3. Editing child.example directly MUST still strictly enforce ErrCNAMEAlone and ErrTargetAlias!
	childEd := x.signedIn("child-editor", false, false)
	x.permit("child-editor", "child.example", auth.Editor)
	x.do(call{
		method: put, path: "/zones/child.example/rrsets/www/A", session: childEd,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.99"}},
	}).want(422, "invalid_zone")
	x.do(call{
		method: put, path: "/zones/child.example/rrsets/mx2/MX", session: childEd,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"10 mail.child.example."}},
	}).want(422, "invalid_zone")

	// Linking a new zone child3.example (with @ MX 10 mail.child3.example.) to tpl.example via PUT /options
	// directly edits child3.example, so strict validation refuses it with 422 invalid_request (not 500).
	x.addZone("child3.example")
	x.put("child3.example", "@", "MX", "10 mail.child3.example.")
	vChild3 := version(x.do(call{method: get, path: "/zones/child3.example", session: admin}).want(200, ""))
	x.do(call{
		method: put, path: "/zones/child3.example/options", session: admin, ifMatch: vChild3,
		body: object{"template": "tpl.example"},
	}).want(422, "invalid_request")

	// 4. Direct defense-in-depth unit check on viewResult and refusal/findingOf for cross-zone ItemErrors.
	req := &request{Context: t.Context(), zone: mustName("tpl.example.")}
	crossZoneErr := &store.ItemError{
		Index: -1,
		Key:   store.ZoneKey(mustName("child.example.")),
		Err: &dns.Problem{
			Name:   mustName("child.example."),
			Type:   dns.TypeMX,
			Field:  "exchange",
			Target: mustName("mail.child.example."),
			Err:    dns.ErrTargetAlias,
		},
	}
	resView, err := x.viewResult(req, store.Result{Problems: []*store.ItemError{crossZoneErr}}, nil, 1)
	if err != nil {
		t.Fatalf("viewResult(cross-zone problem): %v", err)
	}
	if len(resView.Problems) != 0 {
		t.Fatalf("viewResult leaked cross-zone problem: %+v", resView.Problems)
	}
	f := req.findingOf(crossZoneErr, true, 1)
	if f.Name != nil || f.Type != nil || f.Field != nil || f.Index != nil ||
		f.Detail != "The change would affect another zone." || strings.Contains(strings.ToLower(f.Detail), "child") {
		t.Fatalf("findingOf leaked cross-zone details: %+v", f)
	}
	refProb, ok := errors.AsType[*problem](req.refusal([]*store.ItemError{crossZoneErr}, true, 1))
	if !ok || refProb.code != "invalid_zone" || strings.Contains(strings.ToLower(refProb.detail), "child") {
		t.Fatalf("refusal leaked cross-zone details: %+v", refProb)
	}
	impProb, ok := errors.AsType[*problem](importInvalidProblem(mustName("tpl.example."), []*store.ItemError{crossZoneErr}))
	if !ok || impProb.code != "invalid_request" || strings.Contains(strings.ToLower(impProb.detail), "child") {
		t.Fatalf("importInvalidProblem leaked cross-zone details: %+v", impProb)
	}
}

func TestAudit069SyncPTROracleAndDisabledReverseZone(t *testing.T) {
	x := newTester(t)
	admin := x.signedIn("admin", true, false)

	x.addZone("tenant.example")
	x.addZone("2.0.192.in-addr.arpa")
	x.addZone("8.b.d.0.1.0.0.2.ip6.arpa")
	x.addZone("100.51.198.in-addr.arpa")

	// Pre-seed PTR records in active and soon-to-be-disabled reverse zones:
	// - 10 -> matches attacker hostname (probe.tenant.example.)
	// - 11 -> points to another tenant (secret.victim.example.)
	// - 12 -> absent
	// - 2001:db8::a -> matches probe6.tenant.example.
	// - 198.51.100.20 -> matches dis-probe.tenant.example. (in disabled reverse zone)
	x.put("2.0.192.in-addr.arpa", "10", "PTR", "probe.tenant.example.")
	x.put("2.0.192.in-addr.arpa", "11", "PTR", "secret.victim.example.")
	x.put("8.b.d.0.1.0.0.2.ip6.arpa", "a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0", "PTR", "probe6.tenant.example.")
	x.put("100.51.198.in-addr.arpa", "20", "PTR", "dis-probe.tenant.example.")

	vDisRev := version(x.do(call{method: get, path: "/zones/100.51.198.in-addr.arpa", session: admin}).want(200, ""))
	x.do(call{
		method: put, path: "/zones/100.51.198.in-addr.arpa/options", session: admin, ifMatch: vDisRev,
		body: object{"disabled": true},
	}).want(200, "")

	ed := x.signedIn("tenant-ed", false, false)
	x.permit("tenant-ed", "tenant.example", auth.Editor)

	// 1. Editor without access to any reverse zone: dry_run=true responses for active invisible reverse
	// zone (IPv4 & IPv6), disabled invisible reverse zone, and unhosted IP MUST all be 200 OK with
	// identical structure (no problems, no warnings, no batch, same content_version, only forward change).
	dryProbe := func(name, typ, ip string) *answer {
		t.Helper()
		rep := x.do(call{
			method: post, path: "/zones/tenant.example/batches?dry_run=true", session: ed,
			body: object{"changes": []any{
				object{"op": "put", "name": name, "type": typ, "ttl": 300, "records": []string{ip}, "sync_ptr": true, "version": nil},
			}},
		}).want(200, "")
		if rep.body["batch"] != nil || len(arrayOf(rep.body["problems"])) != 0 || len(arrayOf(rep.body["warnings"])) != 0 {
			t.Fatalf("dry_run(%s %s %s) unexpected result: %s", name, typ, ip, rep.raw)
		}
		if chs := arrayOf(rep.body["changes"]); len(chs) != 1 || objectOf(chs[0])["type"] != typ {
			t.Fatalf("dry_run(%s %s %s) unexpected changes: %s", name, typ, ip, rep.raw)
		}
		return rep
	}
	dryActive4 := dryProbe("probe", "A", "192.0.2.10")
	dryDisabled4 := dryProbe("probe", "A", "198.51.100.20")
	dryUnhosted4 := dryProbe("probe", "A", "203.0.113.10")
	if dryActive4.body["content_version"] != dryUnhosted4.body["content_version"] ||
		dryDisabled4.body["content_version"] != dryUnhosted4.body["content_version"] {
		t.Fatalf("content_version mismatch across active/disabled/unhosted dry_run")
	}
	dryActive6 := dryProbe("probe6", "AAAA", "2001:db8::a")
	dryUnhosted6 := dryProbe("probe6", "AAAA", "2001:db8:dead::a")
	if dryActive6.body["content_version"] != dryUnhosted6.body["content_version"] {
		t.Fatalf("IPv6 content_version mismatch across active/unhosted dry_run")
	}

	// Real PUT with sync_ptr=true covering matching PTR (.10), other-target PTR (.11), absent PTR (.12),
	// and disabled reverse zone (.20) returns 200 OK without touching any PTR.
	putA := x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/probe/A", session: ed,
		header: http.Header{"If-None-Match": {"*"}},
		body: object{
			"ttl":      300,
			"records":  []string{"192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.20"},
			"sync_ptr": true,
		},
	}).want(200, "")
	putA6 := x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/probe6/AAAA", session: ed,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"2001:db8::a"}, "sync_ptr": true},
	}).want(200, "")

	// Dry-run and real replacement/deletion with sync_ptr=true also return 200 OK and leave all PTRs intact
	// (no PTR target oracle on .10 vs .11 vs .12 vs unhosted 203.0.113.99).
	x.do(call{
		method: post, path: "/zones/tenant.example/batches?dry_run=true", session: ed,
		body: object{"changes": []any{
			object{"op": "delete", "name": "probe", "type": "A", "sync_ptr": true, "version": version(putA)},
		}},
	}).want(200, "")
	repA := x.do(call{
		method: post, path: "/zones/tenant.example/batches", session: ed,
		body: object{"changes": []any{
			object{"op": "put", "name": "probe", "type": "A", "ttl": 300, "records": []string{"203.0.113.99"}, "sync_ptr": true, "version": version(putA)},
			object{"op": "delete", "name": "probe6", "type": "AAAA", "sync_ptr": true, "version": version(putA6)},
		}},
	}).want(200, "")
	x.do(call{
		method: post, path: "/zones/tenant.example/batches", session: ed,
		body: object{"changes": []any{
			object{"op": "delete", "name": "probe", "type": "A", "sync_ptr": true, "version": repA.text("batch")},
		}},
	}).want(200, "")

	// Verify every PTR in 2.0.192, 8.b.d.0.1.0.0.2, and disabled 100.51.198 is untouched!
	if got := texts(x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/10/PTR", session: admin}).want(200, "").body["records"]); len(got) != 1 || got[0] != "probe.tenant.example." {
		t.Fatalf("10/PTR mutated: %v", got)
	}
	if got := texts(x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/11/PTR", session: admin}).want(200, "").body["records"]); len(got) != 1 || got[0] != "secret.victim.example." {
		t.Fatalf("11/PTR mutated: %v", got)
	}
	x.do(call{method: get, path: "/zones/2.0.192.in-addr.arpa/rrsets/12/PTR", session: admin}).want(404, "not_found")
	if got := texts(x.do(call{method: get, path: "/zones/8.b.d.0.1.0.0.2.ip6.arpa/rrsets/a.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0/PTR", session: admin}).want(200, "").body["records"]); len(got) != 1 || got[0] != "probe6.tenant.example." {
		t.Fatalf("IPv6 PTR mutated: %v", got)
	}
	if got := texts(x.do(call{method: get, path: "/zones/100.51.198.in-addr.arpa/rrsets/20/PTR", session: admin}).want(200, "").body["records"]); len(got) != 1 || got[0] != "dis-probe.tenant.example." {
		t.Fatalf("disabled zone 20/PTR mutated: %v", got)
	}

	// 2. Viewer who CAN see 2.0.192.in-addr.arpa gets 403 forbidden on upsert AND on removal/replacement
	// (including dry_run=true), even when the PTR points to another host (.11) or does not exist (.12)!
	vOther := version(x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/v-other/A", session: ed,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.11"}},
	}).want(200, ""))
	vMissing := version(x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/v-missing/A", session: ed,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.12"}},
	}).want(200, ""))

	x.permit("tenant-ed", "2.0.192.in-addr.arpa", auth.Viewer)

	// Upsert via PUT and dry_run batch -> 403 forbidden.
	x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/v-new/A", session: ed,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.40"}, "sync_ptr": true},
	}).want(403, "forbidden")
	x.do(call{
		method: post, path: "/zones/tenant.example/batches?dry_run=true", session: ed,
		body: object{"changes": []any{
			object{"op": "put", "name": "v-new", "type": "A", "ttl": 300, "records": []string{"192.0.2.40"}, "sync_ptr": true, "version": nil},
		}},
	}).want(403, "forbidden")

	// Removal and replacement of .11 (other target) and .12 (absent PTR) -> 403 forbidden (both dry_run and commit).
	for _, tc := range []struct {
		name string
		ver  string
	}{
		{"v-other", vOther},
		{"v-missing", vMissing},
	} {
		for _, q := range []string{"?dry_run=true", ""} {
			x.do(call{
				method: post, path: "/zones/tenant.example/batches" + q, session: ed,
				body: object{"changes": []any{
					object{"op": "delete", "name": tc.name, "type": "A", "sync_ptr": true, "version": tc.ver},
				}},
			}).want(403, "forbidden")
			x.do(call{
				method: post, path: "/zones/tenant.example/batches" + q, session: ed,
				body: object{"changes": []any{
					object{"op": "put", "name": tc.name, "type": "A", "ttl": 300, "records": []string{"203.0.113.50"}, "sync_ptr": true, "version": tc.ver},
				}},
			}).want(403, "forbidden")
		}
	}

	// ACME-only token attempting A edits with sync_ptr=true -> 403 credential_not_accepted.
	acmeTok := x.do(call{
		method: post, path: "/tokens", session: admin,
		body: object{"name": "acme-069", "role": "editor", "zones": nil, "acme_only": true, "acme_name": nil, "expires_at": nil},
	}).want(201, "").text("secret")
	x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/acme-try/A", token: acmeTok,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"192.0.2.41"}, "sync_ptr": true},
	}).want(403, "credential_not_accepted")
	x.do(call{
		method: post, path: "/zones/tenant.example/batches", token: acmeTok,
		body: object{"changes": []any{
			object{"op": "delete", "name": "v-other", "type": "A", "sync_ptr": true, "version": vOther},
		}},
	}).want(403, "credential_not_accepted")

	// 3. Disabled reverse zone (100.51.198.in-addr.arpa) is ignored by sync_ptr even for an administrator!
	admDisPut := x.do(call{
		method: put, path: "/zones/tenant.example/rrsets/dis-probe/A", session: admin,
		header: http.Header{"If-None-Match": {"*"}},
		body:   object{"ttl": 300, "records": []string{"198.51.100.20", "198.51.100.21"}, "sync_ptr": true},
	}).want(200, "")
	x.do(call{method: get, path: "/zones/100.51.198.in-addr.arpa/rrsets/21/PTR", session: admin}).want(404, "not_found")
	x.do(call{
		method: post, path: "/zones/tenant.example/batches", session: admin,
		body: object{"changes": []any{
			object{"op": "delete", "name": "dis-probe", "type": "A", "sync_ptr": true, "version": version(admDisPut)},
		}},
	}).want(200, "")
	if got := texts(x.do(call{method: get, path: "/zones/100.51.198.in-addr.arpa/rrsets/20/PTR", session: admin}).want(200, "").body["records"]); len(got) != 1 || got[0] != "dis-probe.tenant.example." {
		t.Fatalf("admin sync_ptr deleted PTR from disabled reverse zone: %v", got)
	}
}

package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/config"
)

// mockS3Server is a path-style S3 test server that strictly verifies AWS Signature Version 4
// HMAC-SHA256 signatures on every request and supports PutObject, GetObject, DeleteObject,
// and paginated ListObjectsV2.
type mockS3Server struct {
	mu        sync.Mutex
	bucket    string
	region    string
	accessKey string
	secretKey string
	pageSize  int
	failPut   int // number of upcoming PUT requests to fail with 500
	objects   map[string]mockS3Obj
	requests  []string
	server    *httptest.Server
}

type mockS3Obj struct {
	data         []byte
	lastModified time.Time
}

func newMockS3(t *testing.T, bucket, region, accessKey, secretKey string) *mockS3Server {
	t.Helper()
	m := &mockS3Server{
		bucket:    bucket,
		region:    region,
		accessKey: accessKey,
		secretKey: secretKey,
		pageSize:  1000,
		objects:   make(map[string]mockS3Obj),
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.handle))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockS3Server) verifySigV4(r *http.Request, body []byte) (bool, string) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") {
		return false, "missing AWS4-HMAC-SHA256 prefix"
	}
	parts := strings.Split(strings.TrimPrefix(auth, "AWS4-HMAC-SHA256 "), ",")
	kv := make(map[string]string, len(parts))
	for _, p := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			return false, "malformed auth header"
		}
		kv[k] = v
	}
	cred := kv["Credential"]
	signedHeaders := kv["SignedHeaders"]
	gotSig := kv["Signature"]
	if cred == "" || signedHeaders == "" || gotSig == "" {
		return false, "incomplete auth parameters"
	}
	credParts := strings.Split(cred, "/")
	if len(credParts) != 5 {
		return false, "malformed credential scope"
	}
	if credParts[0] != m.accessKey || credParts[2] != m.region || credParts[3] != "s3" || credParts[4] != "aws4_request" {
		return false, "credential mismatch"
	}
	dateStamp := credParts[1]
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" || !strings.HasPrefix(amzDate, dateStamp+"T") {
		return false, "x-amz-date mismatch"
	}
	payloadHash := sha256Hex(body)
	if r.Header.Get("X-Amz-Content-Sha256") != payloadHash {
		return false, "x-amz-content-sha256 mismatch"
	}

	// Recompute canonical headers from SignedHeaders.
	var canonHdrs strings.Builder
	for hName := range strings.SplitSeq(signedHeaders, ";") {
		var val string
		if hName == "host" {
			val = r.Host
		} else {
			val = r.Header.Get(hName)
		}
		canonHdrs.WriteString(hName)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(collapseSpaces(val))
		canonHdrs.WriteByte('\n')
	}

	canonURI := r.URL.EscapedPath()
	// Recompute canonical query string from URL query.
	var qParams [][2]string
	for k, vals := range r.URL.Query() {
		for _, v := range vals {
			qParams = append(qParams, [2]string{k, v})
		}
	}
	canonQuery := awsCanonicalQuery(qParams)

	canonicalRequest := strings.Join([]string{
		r.Method,
		canonURI,
		canonQuery,
		canonHdrs.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := dateStamp + "/" + m.region + "/s3/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := awsSigningKey(m.secretKey, dateStamp, m.region, "s3")
	wantSig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
		return false, "signature mismatch"
	}
	return true, ""
}

func (m *mockS3Server) handle(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()

	if ok, reason := m.verifySigV4(r, body); !ok {
		http.Error(w, "<Error><Code>SignatureDoesNotMatch</Code><Message>"+reason+"</Message></Error>", http.StatusForbidden)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, r.Method+" "+r.URL.RequestURI())

	trimmed := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, hasKey := strings.Cut(trimmed, "/")
	if bucket != m.bucket {
		http.Error(w, "<Error><Code>NoSuchBucket</Code></Error>", http.StatusNotFound)
		return
	}

	if r.Method == http.MethodGet && (!hasKey || key == "") && r.URL.Query().Get("list-type") == "2" {
		m.handleListV2(w, r)
		return
	}

	switch r.Method {
	case http.MethodPut:
		if m.failPut > 0 {
			m.failPut--
			http.Error(w, "<Error><Code>InternalError</Code></Error>", http.StatusInternalServerError)
			return
		}
		m.objects[key] = mockS3Obj{
			data:         bytes.Clone(body),
			lastModified: time.Now().UTC(),
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodGet:
		obj, ok := m.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(obj.data)
	case http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (m *mockS3Server) handleListV2(w http.ResponseWriter, r *http.Request) {
	prefix := r.URL.Query().Get("prefix")
	after := r.URL.Query().Get("continuation-token")

	var keys []string
	for k := range m.objects {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)

	start := 0
	if after != "" {
		for i, k := range keys {
			if k > after {
				start = i
				break
			}
			start = len(keys)
		}
	}

	end := min(start+m.pageSize, len(keys))
	res := struct {
		XMLName               xml.Name           `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		IsTruncated           bool               `xml:"IsTruncated"`
		NextContinuationToken string             `xml:"NextContinuationToken,omitempty"`
		Contents              []listBucketObject `xml:"Contents"`
	}{}
	for _, k := range keys[start:end] {
		obj := m.objects[k]
		res.Contents = append(res.Contents, listBucketObject{
			Key:          k,
			LastModified: obj.lastModified.Format(time.RFC3339),
			Size:         int64(len(obj.data)),
			ETag:         `"` + sha256Hex(obj.data)[:32] + `"`,
		})
	}
	if end < len(keys) {
		res.IsTruncated = true
		res.NextContinuationToken = keys[end-1]
	}
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(res)
}

func s3ConfigFor(m *mockS3Server, prefix string, maxAge time.Duration) config.BackupS3 {
	return config.BackupS3{
		Endpoint:  m.server.URL,
		Bucket:    m.bucket,
		Prefix:    prefix,
		Region:    m.region,
		AccessKey: config.NewSecret(m.accessKey),
		SecretKey: config.NewSecret(m.secretKey),
		MaxAge:    maxAge,
	}
}

func TestS3ClientSigV4CRUDPaginationAndRotation(t *testing.T) {
	ctx := context.Background()
	mock := newMockS3(t, "udns-backups", "eu-central-1", "AKIAEXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	mock.pageSize = 2 // force multi-page ListObjectsV2 pagination!

	now := time.Date(2026, 12, 17, 3, 10, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	client, err := NewS3Client(s3ConfigFor(mock, "prod/dns", 30*24*time.Hour), "ns1", nil, clock)
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}
	if got := client.ObjectPrefix(); got != "prod/dns/ns1/" {
		t.Fatalf("ObjectPrefix = %q, want prod/dns/ns1/", got)
	}

	// Upload 5 backups spanning 45 days ago to today, plus one belonging to another server.
	agesDays := []int{45, 35, 31, 15, 0}
	for _, age := range agesDays {
		ts := now.AddDate(0, 0, -age)
		fname := formatBackupFilename(ts, "ns1")
		key := client.ObjectKey(fname)
		payload := []byte("encrypted-backup-day-" + fname)
		if err := client.PutObject(ctx, key, payload); err != nil {
			t.Fatalf("PutObject(%s): %v", key, err)
		}
		got, err := client.GetObject(ctx, key)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("GetObject(%s) = (%q, %v), want %q", key, got, err, payload)
		}
	}
	// Put another server's old backup that must NOT be touched by ns1 rotation.
	otherKey := "prod/dns/ns2/" + formatBackupFilename(now.AddDate(0, 0, -60), "ns2")
	if err := client.PutObject(ctx, otherKey, []byte("ns2-old")); err != nil {
		t.Fatal(err)
	}

	// ListBackups must paginate and return all 5 backups for ns1 sorted newest-first.
	listed, err := client.ListBackups(ctx)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(listed) != 5 {
		t.Fatalf("ListBackups len = %d, want 5", len(listed))
	}
	if !listed[0].Timestamp.Equal(now) {
		t.Fatalf("newest S3 backup = %v, want %v", listed[0].Timestamp, now)
	}

	// RotateS3 with max_age = 30d deletes ages 45, 35, 31 (3 objects) and keeps 15 and 0.
	deleted, err := client.RotateS3(ctx, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("RotateS3: %v", err)
	}
	if deleted != 3 {
		t.Fatalf("RotateS3 deleted = %d, want 3", deleted)
	}
	after, err := client.ListBackups(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != 2 {
		t.Fatalf("remaining S3 backups = %d, want 2", len(after))
	}
	// Confirm ns2's old backup is still untouched.
	if _, err := client.GetObject(ctx, otherKey); err != nil {
		t.Fatalf("ns2 backup was unexpectedly removed: %v", err)
	}

	// Wrong secret key must be rejected with 403 SignatureDoesNotMatch by mock S3!
	badCfg := s3ConfigFor(mock, "prod/dns", 30*24*time.Hour)
	badCfg.SecretKey = config.NewSecret("wrong-secret-key-value")
	badClient, err := NewS3Client(badCfg, "ns1", nil, clock)
	if err != nil {
		t.Fatal(err)
	}
	if err := badClient.PutObject(ctx, badClient.ObjectKey("test.udnsbak"), []byte("x")); !errors.Is(err, ErrS3Request) {
		t.Fatalf("wrong S3 secret err = %v, want ErrS3Request (403)", err)
	}
}

func TestS3ClientDefaultsAndErrors(t *testing.T) {
	ctx := context.Background()
	mock := newMockS3(t, "bkt", DefaultS3Region, "ak", "sk")
	cfg := s3ConfigFor(mock, "", 0)
	cfg.Region = "" // should default to us-east-1
	c, err := NewS3Client(cfg, "ns1", nil, nil)
	if err != nil {
		t.Fatalf("NewS3Client default region: %v", err)
	}
	if c.ObjectPrefix() != "ns1/" {
		t.Fatalf("empty prefix ObjectPrefix = %q, want ns1/", c.ObjectPrefix())
	}
	if err := c.PutObject(ctx, c.ObjectKey("a.udnsbak"), []byte("ok")); err != nil {
		t.Fatalf("PutObject default region: %v", err)
	}
	if err := c.DeleteObject(ctx, c.ObjectKey("a.udnsbak")); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}
	if _, err := c.GetObject(ctx, c.ObjectKey("missing.udnsbak")); !errors.Is(err, ErrS3Request) {
		t.Fatalf("missing GetObject err = %v, want ErrS3Request", err)
	}

	// Invalid configs return ErrS3NotConfigured.
	if _, err := NewS3Client(config.BackupS3{}, "ns1", nil, nil); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("empty config err = %v", err)
	}
	if _, err := NewS3Client(config.BackupS3{Endpoint: "http://127.0.0.1:9000"}, "ns1", nil, nil); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("missing bucket err = %v", err)
	}
	if _, err := NewS3Client(config.BackupS3{Endpoint: "http://127.0.0.1:9000", Bucket: "bkt"}, "ns1", nil, nil); !errors.Is(err, ErrS3NotConfigured) {
		t.Fatalf("missing creds err = %v", err)
	}
	for _, badEndpoint := range []string{
		"ftp://127.0.0.1:9000",
		"https://user:pass@127.0.0.1:9000",
		"https://user@127.0.0.1:9000",
		"https://127.0.0.1:9000?foo=bar",
		"https://127.0.0.1:9000?",
		"https://127.0.0.1:9000#fragment",
		"https://127.0.0.1:9000#",
	} {
		if _, err := NewS3Client(config.BackupS3{
			Endpoint:  badEndpoint,
			Bucket:    "bkt",
			AccessKey: config.NewSecret("ak"),
			SecretKey: config.NewSecret("sk"),
		}, "ns1", nil, nil); !errors.Is(err, ErrS3NotConfigured) {
			t.Fatalf("endpoint %q err = %v, want ErrS3NotConfigured", badEndpoint, err)
		}
	}

	// Oversized GetObject is rejected with ErrPayloadTooLarge.
	if err := c.PutObject(ctx, c.ObjectKey("big.udnsbak"), bytes.Repeat([]byte("A"), 128)); err != nil {
		t.Fatal(err)
	}
	origMax := maxBackupFileSize
	maxBackupFileSize = 64
	t.Cleanup(func() { maxBackupFileSize = origMax })
	if _, err := c.GetObject(ctx, c.ObjectKey("big.udnsbak")); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized GetObject err = %v, want ErrPayloadTooLarge", err)
	}
	maxBackupFileSize = origMax

	// Redirect refusal and malformed XML / 500 responses.
	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPut:
			http.Redirect(w, r, "http://evil.invalid/", http.StatusFound)
		case r.Method == http.MethodDelete:
			http.Error(w, strings.Repeat("X", 400), http.StatusInternalServerError)
		case r.URL.Query().Get("list-type") == "2":
			_, _ = w.Write([]byte("<broken-xml"))
		}
	}))
	defer errSrv.Close()
	errClient, err := NewS3Client(config.BackupS3{
		Endpoint:  errSrv.URL,
		Bucket:    "bkt",
		AccessKey: config.NewSecret("ak"),
		SecretKey: config.NewSecret("sk"),
	}, "ns1", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := errClient.PutObject(ctx, "k", []byte("v")); !errors.Is(err, ErrS3Request) {
		t.Fatalf("redirect PutObject err = %v, want ErrS3Request", err)
	}
	if err := errClient.DeleteObject(ctx, "k"); !errors.Is(err, ErrS3Request) {
		t.Fatalf("500 DeleteObject err = %v, want ErrS3Request", err)
	}
	if _, err := errClient.ListObjectsV2(ctx, ""); !errors.Is(err, ErrS3Request) {
		t.Fatalf("bad XML ListObjectsV2 err = %v, want ErrS3Request", err)
	}

	// Utility helper coverage.
	if got := awsURIEncodePath(""); got != "/" {
		t.Fatalf("awsURIEncodePath empty = %q", got)
	}
	if got := awsURIEncodePath("rel/path with space"); got != "/rel/path%20with%20space" {
		t.Fatalf("awsURIEncodePath rel = %q", got)
	}
	if _, err := parseS3Time("not-a-time"); err == nil {
		t.Fatal("parseS3Time accepted invalid time")
	}
}

func TestSanitizeS3BodyUTF8AndControlChars(t *testing.T) {
	cases := []struct {
		name      string
		in        []byte
		wantTrunc bool
	}{
		{"2byte_cross_256", []byte("a" + strings.Repeat("é", 130)), true},
		{"2byte_exact_256", []byte(strings.Repeat("é", 130)), true},
		{"3byte_cross_256", []byte("ab" + strings.Repeat("中", 90)), true},
		{"4byte_cross_256", []byte("abc" + strings.Repeat("🚀", 70)), true},
		{"invalid_utf8_bytes", []byte{'o', 'k', 0xff, 0xfe, '!', 0xc3}, false},
		{"c0_del_c1_and_bidi", []byte("err\x00\x07\x1b[31m\x7f\u0085\u009b\r\n\t\u2028\u2029\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069msg"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := sanitizeS3Body(tc.in)
			if !utf8.ValidString(out) {
				t.Fatalf("sanitizeS3Body produced invalid UTF-8: %x", []byte(out))
			}
			for _, r := range out {
				if unicode.IsControl(r) {
					t.Fatalf("output still contains control rune %U: %q", r, out)
				}
				if isBidiControl(r) {
					t.Fatalf("output still contains bidi rune %U: %q", r, out)
				}
				if r == 0x2028 || r == 0x2029 {
					t.Fatalf("output still contains line/paragraph separator %U: %q", r, out)
				}
			}
			if tc.wantTrunc {
				if !strings.HasSuffix(out, "...") {
					t.Fatalf("expected truncated output with ellipsis, got %q (len=%d)", out, len(out))
				}
				prefix := strings.TrimSuffix(out, "...")
				if len(prefix) > 256 || len(prefix) < 253 {
					t.Fatalf("truncated prefix len = %d, want in [253, 256]", len(prefix))
				}
			}
		})
	}

	got := sanitizeS3Body([]byte("  hello\r\nworld\t\x00\u202e!  "))
	if got != "hello  world !" {
		t.Fatalf("sanitizeS3Body = %q, want %q", got, "hello  world !")
	}
}

func TestS3ListAndRotateRejectUntrustedXMLKeys(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	validOldKey := "prod/dns/ns1/" + formatBackupFilename(now.AddDate(0, 0, -45), "ns1")
	validFreshKey := "prod/dns/ns1/" + formatBackupFilename(now.AddDate(0, 0, -5), "ns1")

	untrustedKeys := []string{
		"prod/dns/ns2/" + formatBackupFilename(now.AddDate(0, 0, -60), "ns2"),
		"prod/dns/ns1/../ns2/" + formatBackupFilename(now.AddDate(0, 0, -60), "ns2"),
		"prod/dns/ns1/nested/" + formatBackupFilename(now.AddDate(0, 0, -60), "ns1"),
		`prod/dns/ns1/..\ns2\` + formatBackupFilename(now.AddDate(0, 0, -60), "ns2"),
		"prod/dns/ns1/.hidden-" + formatBackupFilename(now.AddDate(0, 0, -60), "ns1"),
		"prod/dns/ns1/readme.txt",
		"prod/dns/ns1/",
		"other/prefix/" + formatBackupFilename(now.AddDate(0, 0, -60), "ns1"),
	}

	var mu sync.Mutex
	var deletedPaths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
			res := struct {
				XMLName  xml.Name           `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
				Contents []listBucketObject `xml:"Contents"`
			}{}
			all := append([]string{validOldKey, validFreshKey}, untrustedKeys...)
			for _, k := range all {
				res.Contents = append(res.Contents, listBucketObject{
					Key:          k,
					LastModified: now.AddDate(0, 0, -60).Format(time.RFC3339),
					Size:         123,
				})
			}
			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(res)
		case r.Method == http.MethodDelete:
			mu.Lock()
			deletedPaths = append(deletedPaths, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected request", http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	client, err := NewS3Client(config.BackupS3{
		Endpoint:  srv.URL,
		Bucket:    "bkt",
		Prefix:    "prod/dns",
		AccessKey: config.NewSecret("ak"),
		SecretKey: config.NewSecret("sk"),
		MaxAge:    30 * 24 * time.Hour,
	}, "ns1", nil, func() time.Time { return now })
	if err != nil {
		t.Fatalf("NewS3Client: %v", err)
	}

	entries, err := client.ListBackups(ctx)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("ListBackups returned %d entries (%+v), want only 2 trusted keys", len(entries), entries)
	}
	if entries[0].Key != validFreshKey || entries[1].Key != validOldKey {
		t.Fatalf("unexpected listed keys: %+v", entries)
	}

	deleted, err := client.RotateS3(ctx, 30*24*time.Hour)
	if err != nil {
		t.Fatalf("RotateS3: %v", err)
	}
	if deleted != 1 {
		t.Fatalf("RotateS3 deleted = %d, want 1", deleted)
	}
	mu.Lock()
	gotDeleted := slices.Clone(deletedPaths)
	mu.Unlock()
	wantPath := "/bkt/" + validOldKey
	if len(gotDeleted) != 1 || gotDeleted[0] != wantPath {
		t.Fatalf("DELETE paths = %v, want [%s]", gotDeleted, wantPath)
	}

	// Defense-in-depth: direct validation of edge cases in validBackupObjectKey.
	if _, ok := validBackupObjectKey("ns1/a.udnsbak", ""); ok {
		t.Fatal("empty prefix should be rejected")
	}
	if _, ok := validBackupObjectKey("a/../ns1/file.udnsbak", "a/../ns1/"); ok {
		t.Fatal("prefix containing .. should be rejected")
	}
}

func TestS3ListObjectsV2BodyAndObjectLimits(t *testing.T) {
	ctx := context.Background()

	// Verify production safety defaults.
	if s3ListBodyLimit != 16<<20 {
		t.Fatalf("s3ListBodyLimit = %d, want %d", s3ListBodyLimit, 16<<20)
	}
	if s3ListObjectLimit != 100_000 {
		t.Fatalf("s3ListObjectLimit = %d, want 100000", s3ListObjectLimit)
	}

	// 1. Oversized XML response (> s3ListBodyLimit) is explicitly rejected instead of silently truncated.
	t.Run("oversized_xml_body", func(t *testing.T) {
		var payload []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		client, err := NewS3Client(config.BackupS3{
			Endpoint:  srv.URL,
			Bucket:    "bkt",
			AccessKey: config.NewSecret("ak"),
			SecretKey: config.NewSecret("sk"),
		}, "ns1", nil, nil)
		if err != nil {
			t.Fatal(err)
		}

		// Valid XML with a trailing comment so exact-limit succeeds and limit+1 fails explicitly.
		const xmlPrefix = `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><IsTruncated>false</IsTruncated><!--`
		const xmlSuffix = `--></ListBucketResult>`
		const testLimit = 256

		origLimit := s3ListBodyLimit
		s3ListBodyLimit = testLimit
		t.Cleanup(func() { s3ListBodyLimit = origLimit })

		padLen := testLimit - len(xmlPrefix) - len(xmlSuffix)
		payload = []byte(xmlPrefix + strings.Repeat("a", padLen) + xmlSuffix)
		if len(payload) != testLimit {
			t.Fatalf("test setup: len(payload) = %d, want %d", len(payload), testLimit)
		}
		if objs, err := client.ListObjectsV2(ctx, ""); err != nil || len(objs) != 0 {
			t.Fatalf("exact-limit ListObjectsV2 = (%v, %v), want empty nil", objs, err)
		}

		payload = []byte(xmlPrefix + strings.Repeat("a", padLen+1) + xmlSuffix)
		if _, err := client.ListObjectsV2(ctx, ""); !errors.Is(err, ErrPayloadTooLarge) || !errors.Is(err, ErrS3Request) {
			t.Fatalf("oversized ListObjectsV2 err = %v, want ErrS3Request + ErrPayloadTooLarge", err)
		}
	})

	// 2. Accumulated objects across pages exceeding s3ListObjectLimit are rejected.
	t.Run("max_accumulated_objects", func(t *testing.T) {
		mock := newMockS3(t, "bkt", DefaultS3Region, "ak", "sk")
		mock.pageSize = 3
		client, err := NewS3Client(s3ConfigFor(mock, "prod", 0), "ns1", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 5 {
			k := client.ObjectKey(strings.Repeat("a", i+1) + ".udnsbak")
			if err := client.PutObject(ctx, k, []byte("x")); err != nil {
				t.Fatal(err)
			}
		}

		origObjLimit := s3ListObjectLimit
		s3ListObjectLimit = 5
		t.Cleanup(func() { s3ListObjectLimit = origObjLimit })

		objs, err := client.ListObjectsV2(ctx, client.ObjectPrefix())
		if err != nil || len(objs) != 5 {
			t.Fatalf("at-limit ListObjectsV2 = (%d, %v), want 5", len(objs), err)
		}

		// Adding a 6th object crosses the limit on page 2.
		if err := client.PutObject(ctx, client.ObjectKey("zzzzzz.udnsbak"), []byte("x")); err != nil {
			t.Fatal(err)
		}
		if _, err := client.ListObjectsV2(ctx, client.ObjectPrefix()); !errors.Is(err, ErrPayloadTooLarge) || !errors.Is(err, ErrS3Request) {
			t.Fatalf("over-object-limit ListObjectsV2 err = %v, want ErrS3Request + ErrPayloadTooLarge", err)
		}
	})
}

type countingReadCloser struct {
	r      io.Reader
	n      int64
	closed bool
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countingReadCloser) Close() error {
	c.closed = true
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestS3ListObjectsV2ErrorStatusAndTruncatedWithoutToken(t *testing.T) {
	ctx := context.Background()

	// 1. Non-200 ListObjectsV2 response with a large error body (> s3MaxErrorBodyBytes) must be
	// handled via s3StatusError (bounded to s3MaxErrorBodyBytes = 64 KiB) before any 16 MiB list read.
	t.Run("non_200_large_body_capped_by_s3StatusError", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status int
			prefix string
		}{
			{"empty_prefix_500", http.StatusInternalServerError, ""},
			{"with_prefix_403", http.StatusForbidden, "prod/ns1/"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				largeErrPayload := bytes.Repeat([]byte("E"), s3MaxErrorBodyBytes*4) // 256 KiB
				var bodyReader *countingReadCloser
				httpClient := &http.Client{
					Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
						bodyReader = &countingReadCloser{r: bytes.NewReader(largeErrPayload)}
						return &http.Response{
							StatusCode: tc.status,
							Body:       bodyReader,
							Header:     make(http.Header),
						}, nil
					}),
				}
				client, err := NewS3Client(config.BackupS3{
					Endpoint:  "http://s3.invalid",
					Bucket:    "bkt",
					AccessKey: config.NewSecret("ak"),
					SecretKey: config.NewSecret("sk"),
				}, "ns1", httpClient, nil)
				if err != nil {
					t.Fatal(err)
				}
				objs, err := client.ListObjectsV2(ctx, tc.prefix)
				if objs != nil {
					t.Fatalf("expected nil objects on HTTP %d, got %v", tc.status, objs)
				}
				if !errors.Is(err, ErrS3Request) {
					t.Fatalf("ListObjectsV2 HTTP %d err = %v, want ErrS3Request", tc.status, err)
				}
				if errors.Is(err, ErrPayloadTooLarge) {
					t.Fatalf("ListObjectsV2 HTTP %d unexpectedly wrapped ErrPayloadTooLarge: %v", tc.status, err)
				}
				if bodyReader == nil || !bodyReader.closed {
					t.Fatal("response body was not closed")
				}
				if bodyReader.n > s3MaxErrorBodyBytes {
					t.Fatalf("non-200 ListObjectsV2 read %d bytes, want <= %d (s3MaxErrorBodyBytes)", bodyReader.n, s3MaxErrorBodyBytes)
				}
			})
		}
	})

	// 2. IsTruncated=true with empty/missing NextContinuationToken must return an explicit error
	// instead of silently returning a partial object list.
	t.Run("truncated_without_next_continuation_token", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			xml  string
		}{
			{
				name: "missing_token_element",
				xml: `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
					`<IsTruncated>true</IsTruncated>` +
					`<Contents><Key>ns1/a.udnsbak</Key><LastModified>2026-12-18T00:00:00Z</LastModified><Size>42</Size></Contents>` +
					`</ListBucketResult>`,
			},
			{
				name: "empty_token_element",
				xml: `<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` +
					`<IsTruncated>true</IsTruncated>` +
					`<NextContinuationToken></NextContinuationToken>` +
					`<Contents><Key>ns1/a.udnsbak</Key><LastModified>2026-12-18T00:00:00Z</LastModified><Size>42</Size></Contents>` +
					`</ListBucketResult>`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/xml")
					_, _ = w.Write([]byte(tc.xml))
				}))
				defer srv.Close()

				client, err := NewS3Client(config.BackupS3{
					Endpoint:  srv.URL,
					Bucket:    "bkt",
					AccessKey: config.NewSecret("ak"),
					SecretKey: config.NewSecret("sk"),
				}, "ns1", nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				objs, err := client.ListObjectsV2(ctx, "ns1/")
				if objs != nil {
					t.Fatalf("expected nil objects for truncated response without token, got %+v", objs)
				}
				if !errors.Is(err, ErrS3Request) {
					t.Fatalf("truncated-without-token err = %v, want ErrS3Request", err)
				}
			})
		}
	})
}

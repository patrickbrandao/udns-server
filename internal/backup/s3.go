package backup

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/patrickbrandao/udns-server/internal/config"
)

const (
	// DefaultS3Region is used when backup.s3.region is empty (compatible with MinIO/RustFS/Garage/AWS).
	DefaultS3Region = "us-east-1"

	// DefaultS3MaxAge is the default retention age for S3 backups (specs/004, specs/015).
	DefaultS3MaxAge = 30 * 24 * time.Hour

	s3ServiceName       = "s3"
	s3MaxErrorBodyBytes = 64 << 10
	s3MaxListPages      = 1000
	s3MaxListBodyBytes  = 16 << 20
	maxS3ListObjects    = 100_000
	s3DefaultTimeout    = 5 * time.Minute
)

// Test-overridable ListObjectsV2 safety limits; default to production caps.
var (
	s3ListBodyLimit   int64 = s3MaxListBodyBytes
	s3ListObjectLimit       = maxS3ListObjects
)

// S3Object represents one object returned by ListObjectsV2.
type S3Object struct {
	Key          string
	LastModified time.Time
	Size         int64
	ETag         string
}

// S3Client is a zero-dependency S3-compatible client signed with AWS Signature Version 4
// using path-style requests (compatible with MinIO, RustFS, Garage, and AWS S3).
type S3Client struct {
	endpoint   *url.URL
	basePath   string
	bucket     string
	prefix     string
	region     string
	serverName string
	accessKey  string
	secretKey  string
	httpClient *http.Client
	now        func() time.Time
}

// NewS3Client builds a validated S3Client from config.BackupS3.
func NewS3Client(cfg config.BackupS3, serverName string, httpClient *http.Client, now func() time.Time) (*S3Client, error) {
	if !cfg.Enabled() {
		return nil, ErrS3NotConfigured
	}
	if cfg.Bucket == "" {
		return nil, fmt.Errorf("%w: bucket is empty", ErrS3NotConfigured)
	}
	if !cfg.AccessKey.IsSet() || !cfg.SecretKey.IsSet() {
		return nil, fmt.Errorf("%w: access_key and secret_key are required", ErrS3NotConfigured)
	}
	if strings.Contains(cfg.Endpoint, "#") {
		return nil, fmt.Errorf("%w: invalid S3 endpoint URL", ErrS3NotConfigured)
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, fmt.Errorf("%w: invalid S3 endpoint URL", ErrS3NotConfigured)
	}
	region := cfg.Region
	if region == "" {
		region = DefaultS3Region
	}
	if httpClient == nil {
		var tr *http.Transport
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{}
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		httpClient = &http.Client{
			Timeout:   s3DefaultTimeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	if now == nil {
		now = time.Now
	}
	return &S3Client{
		endpoint:   u,
		basePath:   strings.TrimRight(u.Path, "/"),
		bucket:     cfg.Bucket,
		prefix:     strings.Trim(cfg.Prefix, "/"),
		region:     region,
		serverName: sanitizeServerName(serverName),
		accessKey:  cfg.AccessKey.Reveal(),
		secretKey:  cfg.SecretKey.Reveal(),
		httpClient: httpClient,
		now:        now,
	}, nil
}

// ObjectPrefix returns "<prefix>/<server_name>/" (or "<server_name>/" when prefix is empty).
func (c *S3Client) ObjectPrefix() string {
	if c.prefix == "" {
		return c.serverName + "/"
	}
	return c.prefix + "/" + c.serverName + "/"
}

// ObjectKey returns "<prefix>/<server_name>/<filename>".
func (c *S3Client) ObjectKey(filename string) string {
	return c.ObjectPrefix() + strings.TrimLeft(filename, "/")
}

// PutObject uploads data to key in the configured bucket.
func (c *S3Client) PutObject(ctx context.Context, key string, data []byte) error {
	req, err := c.newSignedRequest(ctx, http.MethodPut, key, nil, data, "application/octet-stream")
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: PUT %s: %w", ErrS3Request, key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusNoContent {
		return s3StatusError("PUT", key, resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, s3MaxErrorBodyBytes))
	return nil
}

// GetObject downloads key from the configured bucket, bounded by maxBackupFileSize.
func (c *S3Client) GetObject(ctx context.Context, key string) ([]byte, error) {
	req, err := c.newSignedRequest(ctx, http.MethodGet, key, nil, nil, "")
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: GET %s: %w", ErrS3Request, key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, s3StatusError("GET", key, resp)
	}
	if resp.ContentLength > maxBackupFileSize {
		return nil, fmt.Errorf("%w: S3 object %s exceeds %d bytes", ErrPayloadTooLarge, key, maxBackupFileSize)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBackupFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read GET %s: %w", ErrS3Request, key, err)
	}
	if int64(len(data)) > maxBackupFileSize {
		return nil, fmt.Errorf("%w: S3 object %s exceeds %d bytes", ErrPayloadTooLarge, key, maxBackupFileSize)
	}
	return data, nil
}

// DeleteObject deletes key from the configured bucket.
func (c *S3Client) DeleteObject(ctx context.Context, key string) error {
	req, err := c.newSignedRequest(ctx, http.MethodDelete, key, nil, nil, "")
	if err != nil {
		return err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: DELETE %s: %w", ErrS3Request, key, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotFound {
		return s3StatusError("DELETE", key, resp)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, s3MaxErrorBodyBytes))
	return nil
}

type listBucketV2Result struct {
	IsTruncated           bool               `xml:"IsTruncated"`
	NextContinuationToken string             `xml:"NextContinuationToken"`
	Contents              []listBucketObject `xml:"Contents"`
}

type listBucketObject struct {
	Key          string `xml:"Key"`
	LastModified string `xml:"LastModified"`
	Size         int64  `xml:"Size"`
	ETag         string `xml:"ETag"`
}

// ListObjectsV2 lists all objects in the configured bucket under prefix, handling pagination.
func (c *S3Client) ListObjectsV2(ctx context.Context, prefix string) ([]S3Object, error) {
	var out []S3Object
	token := ""
	for range s3MaxListPages {
		params := [][2]string{
			{"list-type", "2"},
		}
		if prefix != "" {
			params = append(params, [2]string{"prefix", prefix})
		}
		if token != "" {
			params = append(params, [2]string{"continuation-token", token})
		}
		req, err := c.newSignedRequest(ctx, http.MethodGet, "", params, nil, "")
		if err != nil {
			return nil, err
		}
		resp, err := c.httpClient.Do(req)
		if err != nil {
			return nil, fmt.Errorf("%w: ListObjectsV2: %w", ErrS3Request, err)
		}
		if resp.StatusCode != http.StatusOK {
			err := s3StatusError("ListObjectsV2", prefix, resp)
			_ = resp.Body.Close()
			return nil, err
		}
		bodyLimit := s3ListBodyLimit
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, bodyLimit+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("%w: read ListObjectsV2 response: %w", ErrS3Request, readErr)
		}
		if int64(len(body)) > bodyLimit {
			return nil, fmt.Errorf("%w: ListObjectsV2 response exceeds %d bytes: %w", ErrS3Request, bodyLimit, ErrPayloadTooLarge)
		}
		var parsed listBucketV2Result
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("%w: decode ListObjectsV2 XML: %w", ErrS3Request, err)
		}
		if len(out)+len(parsed.Contents) > s3ListObjectLimit {
			return nil, fmt.Errorf("%w: ListObjectsV2 exceeded %d objects: %w", ErrS3Request, s3ListObjectLimit, ErrPayloadTooLarge)
		}
		for _, obj := range parsed.Contents {
			lm, _ := parseS3Time(obj.LastModified)
			out = append(out, S3Object{
				Key:          obj.Key,
				LastModified: lm,
				Size:         obj.Size,
				ETag:         strings.Trim(obj.ETag, `"`),
			})
		}
		if !parsed.IsTruncated {
			return out, nil
		}
		if parsed.NextContinuationToken == "" {
			return nil, fmt.Errorf("%w: ListObjectsV2 response truncated without NextContinuationToken", ErrS3Request)
		}
		token = parsed.NextContinuationToken
	}
	return nil, fmt.Errorf("%w: ListObjectsV2 exceeded %d pages", ErrS3Request, s3MaxListPages)
}

// validBackupObjectKey verifies that key resides directly under prefix, contains no traversal
// segments ("..") or unexpected path separators, and names a non-hidden backup file.
func validBackupObjectKey(key, prefix string) (string, bool) {
	if prefix == "" || !strings.HasPrefix(key, prefix) {
		return "", false
	}
	if strings.Contains(key, "\\") || slices.Contains(strings.Split(key, "/"), "..") {
		return "", false
	}
	name := strings.TrimPrefix(key, prefix)
	if name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, backupFileExt) {
		return "", false
	}
	return name, true
}

// ListBackups lists backup files stored in S3 under this server's prefix, sorted newest-first.
func (c *S3Client) ListBackups(ctx context.Context) ([]BackupEntry, error) {
	prefix := c.ObjectPrefix()
	objs, err := c.ListObjectsV2(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var out []BackupEntry
	for _, obj := range objs {
		name, ok := validBackupObjectKey(obj.Key, prefix)
		if !ok {
			continue
		}
		ts := obj.LastModified.UTC()
		if parsed, ok := parseBackupFilenameTime(name); ok {
			ts = parsed
		}
		out = append(out, BackupEntry{
			Name:        name,
			Key:         obj.Key,
			Timestamp:   ts,
			SizeBytes:   obj.Size,
			Destination: "s3",
			ServerName:  c.serverName,
		})
	}
	sortEntriesNewestFirst(out)
	return out, nil
}

// RotateS3 deletes backup objects under this server's S3 prefix whose timestamp is older
// than maxAge relative to c.now() (default DefaultS3MaxAge when maxAge <= 0).
func (c *S3Client) RotateS3(ctx context.Context, maxAge time.Duration) (int, error) {
	if maxAge <= 0 {
		maxAge = DefaultS3MaxAge
	}
	entries, err := c.ListBackups(ctx)
	if err != nil {
		return 0, err
	}
	prefix := c.ObjectPrefix()
	cutoff := c.now().UTC().Add(-maxAge)
	deleted := 0
	for _, e := range entries {
		if _, ok := validBackupObjectKey(e.Key, prefix); !ok {
			continue
		}
		if e.Timestamp.IsZero() || !e.Timestamp.Before(cutoff) {
			continue
		}
		if err := c.DeleteObject(ctx, e.Key); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

// newSignedRequest creates an HTTP request signed with AWS Signature Version 4.
func (c *S3Client) newSignedRequest(ctx context.Context, method, key string, query [][2]string, payload []byte, contentType string) (*http.Request, error) {
	rawPath := c.basePath + "/" + c.bucket
	if key != "" {
		rawPath += "/" + strings.TrimLeft(key, "/")
	}
	canonicalURI := awsURIEncodePath(rawPath)
	canonicalQuery := awsCanonicalQuery(query)

	u := &url.URL{
		Scheme:   c.endpoint.Scheme,
		Host:     c.endpoint.Host,
		Path:     rawPath,
		RawPath:  canonicalURI,
		RawQuery: canonicalQuery,
	}

	var bodyReader io.Reader
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, fmt.Errorf("backup: build S3 request: %w", err)
	}
	// Preserve exact canonical path & query so the wire request matches what is signed.
	req.URL.RawPath = canonicalURI
	req.URL.RawQuery = canonicalQuery
	req.Host = c.endpoint.Host
	if len(payload) > 0 {
		req.ContentLength = int64(len(payload))
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}

	now := c.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	payloadHash := sha256Hex(payload)

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	signHeaders := [][2]string{
		{"host", req.Host},
		{"x-amz-content-sha256", payloadHash},
		{"x-amz-date", amzDate},
	}
	if contentType != "" {
		signHeaders = append(signHeaders, [2]string{"content-type", contentType})
	}
	slices.SortFunc(signHeaders, func(a, b [2]string) int {
		return strings.Compare(a[0], b[0])
	})

	var canonHdrs strings.Builder
	signedNames := make([]string, len(signHeaders))
	for i, h := range signHeaders {
		canonHdrs.WriteString(h[0])
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(collapseSpaces(h[1]))
		canonHdrs.WriteByte('\n')
		signedNames[i] = h[0]
	}
	signedHeadersStr := strings.Join(signedNames, ";")

	canonicalRequest := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		canonHdrs.String(),
		signedHeadersStr,
		payloadHash,
	}, "\n")

	scope := dateStamp + "/" + c.region + "/" + s3ServiceName + "/aws4_request"
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		sha256Hex([]byte(canonicalRequest)),
	}, "\n")

	signingKey := awsSigningKey(c.secretKey, dateStamp, c.region, s3ServiceName)
	signature := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	authHeader := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		c.accessKey, scope, signedHeadersStr, signature)
	req.Header.Set("Authorization", authHeader)
	return req, nil
}

func awsSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	return hmacSHA256(kService, []byte("aws4_request"))
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// awsURIEncode encodes a string per RFC 3986 / AWS SigV4 (unreserved: A-Za-z0-9-_.~).
func awsURIEncode(s string) string {
	const hexChars = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0f])
		}
	}
	return b.String()
}

// awsURIEncodePath encodes each segment of a URI path while preserving '/' separators.
func awsURIEncodePath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		parts[i] = awsURIEncode(seg)
	}
	return strings.Join(parts, "/")
}

// awsCanonicalQuery encodes and sorts query parameters according to AWS SigV4.
func awsCanonicalQuery(params [][2]string) string {
	if len(params) == 0 {
		return ""
	}
	encoded := make([][2]string, len(params))
	for i, kv := range params {
		encoded[i] = [2]string{awsURIEncode(kv[0]), awsURIEncode(kv[1])}
	}
	slices.SortFunc(encoded, func(a, b [2]string) int {
		if c := strings.Compare(a[0], b[0]); c != 0 {
			return c
		}
		return strings.Compare(a[1], b[1])
	})
	var b strings.Builder
	for i, kv := range encoded {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(kv[0])
		b.WriteByte('=')
		b.WriteString(kv[1])
	}
	return b.String()
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func parseS3Time(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, errors.New("invalid S3 timestamp")
}

func s3StatusError(op, key string, resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, s3MaxErrorBodyBytes))
	if key == "" {
		return fmt.Errorf("%w: %s returned HTTP %d: %s", ErrS3Request, op, resp.StatusCode, sanitizeS3Body(body))
	}
	return fmt.Errorf("%w: %s %s returned HTTP %d: %s", ErrS3Request, op, key, resp.StatusCode, sanitizeS3Body(body))
}

func isBidiControl(r rune) bool {
	switch {
	case r == 0x061C, r == 0x200E, r == 0x200F:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	default:
		return false
	}
}

func sanitizeS3Body(body []byte) string {
	var b strings.Builder
	b.Grow(min(len(body), 259))
	for len(body) > 0 {
		r, size := utf8.DecodeRune(body)
		body = body[size:]
		if r == utf8.RuneError && size == 1 {
			continue
		}
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == 0x2028 || r == 0x2029:
			b.WriteByte(' ')
		case unicode.IsControl(r) || isBidiControl(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	const maxBytes = 256
	if len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

package log

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

const (
	// MaxDebugBody is the maximum byte length of a sanitized API body logged in debug mode.
	MaxDebugBody = 16 << 10
	// maxDebugSanitizeBytes bounds the raw input bytes parsed or scanned by SanitizeDebugBody
	// so multi-MiB non-sensitive responses cannot amplify memory while still covering the full
	// 1 MiB API request body limit.
	maxDebugSanitizeBytes = 1 << 20
	debugTruncatedSuffix  = "...[truncated]"
)

// LogDebug queues a debug record (TypeDebug, LevelDebug). Any field whose key names a
// secret is automatically redacted by the logger encoder (specs/004, specs/014).
func (l *Logger) LogDebug(msg string, fields ...Field) {
	l.Log(TypeDebug, LevelDebug, msg, fields...)
}

// DebugDNSRecord holds a decoded DNS request or response for debug mode (specs/014:64).
// Never include TSIG secrets or DNSSEC private key material.
type DebugDNSRecord struct {
	Direction  string // "request" or "response"
	Client     netip.Addr
	Port       uint16
	Transport  string // udp, tcp, dot, doh
	Opcode     string // QUERY, UPDATE, etc.
	Rcode      string // NOERROR, NXDOMAIN, etc.
	ID         uint16
	Flags      string // e.g. "AA RD"
	Question   string // decoded question summary
	Answers    string // decoded answers summary
	Authority  string // decoded authority summary
	Additional string // decoded additional summary (without TSIG secret)
	Size       int
	TSIGKey    string // TSIG key name only, never secret material
}

// LogDebugDNS queues a decoded DNS debug record when TypeDebug is enabled.
func (l *Logger) LogDebugDNS(r DebugDNSRecord) {
	if !l.Enabled(TypeDebug, LevelDebug) {
		return
	}
	fields := []Field{
		String("protocol", "dns"),
		String("direction", r.Direction),
		IP("client", r.Client),
		Int("port", int(r.Port)),
		String("transport", r.Transport),
		String("opcode", r.Opcode),
		String("rcode", r.Rcode),
		Int("dns_id", int(r.ID)),
		String("flags", r.Flags),
		String("question", sanitizePlainText(r.Question)),
		Int("size", r.Size),
	}
	if r.Answers != "" {
		fields = append(fields, String("answers", sanitizePlainText(r.Answers)))
	}
	if r.Authority != "" {
		fields = append(fields, String("authority", sanitizePlainText(r.Authority)))
	}
	if r.Additional != "" {
		fields = append(fields, String("additional", sanitizePlainText(r.Additional)))
	}
	if r.TSIGKey != "" {
		fields = append(fields, String("tsig_key_name", r.TSIGKey))
	}
	l.Log(TypeDebug, LevelDebug, "dns "+r.Direction, fields...)
}

// DebugAPIRecord holds an HTTP/API request or response for debug mode (specs/014:64).
// Headers and bodies are sanitized to guarantee zero secret leakage even in debug mode.
type DebugAPIRecord struct {
	Direction  string // "request" or "response"
	Client     netip.Addr
	Method     string
	Route      string
	Status     int
	Account    string
	DurationUS int64
	Headers    map[string]string
	Body       []byte
	// Sensitive marks endpoints whose body may carry secrets, PEM payloads, or account PII
	// (login, /me, password, users, tokens, TLSA/PEM tools, TSIG, DNSSEC, backup). When true,
	// Body is always omitted and logged as "[redacted]".
	Sensitive bool
}

// LogDebugAPI queues a sanitized HTTP/API debug record when TypeDebug is enabled.
func (l *Logger) LogDebugAPI(r DebugAPIRecord) {
	if !l.Enabled(TypeDebug, LevelDebug) {
		return
	}
	fields := []Field{
		String("protocol", "api"),
		String("direction", r.Direction),
		IP("client", r.Client),
		String("method", r.Method),
		String("route", r.Route),
		Int("status", r.Status),
		nullableString("account", r.Account),
		Int64("duration_us", r.DurationUS),
	}
	if len(r.Headers) > 0 {
		fields = append(fields, String("headers", SanitizeDebugHeaders(r.Headers)))
	}
	if len(r.Body) > 0 || r.Sensitive {
		fields = append(fields, String("body", SanitizeDebugBody(r.Body, r.Sensitive)))
	}
	l.Log(TypeDebug, LevelDebug, "api "+r.Direction, fields...)
}

var (
	bearerPattern       = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	pemPattern          = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----.*?-----END [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----`)
	pemTruncatedPattern = regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----(?:[^"\\]|\\[\s\S])*\\?`)
	udnsTokenPattern    = regexp.MustCompile(`\budns_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b`)
)

// SanitizeDebugHeaders formats HTTP headers for debug logs, redacting any header whose name
// indicates a secret (Authorization, Cookie, Set-Cookie, X-API-Key, X-CSRF-Token, etc.)
// as well as inline Bearer/Basic values.
func SanitizeDebugHeaders(headers map[string]string) string {
	if len(headers) == 0 {
		return ""
	}
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make(map[string]string, len(headers))
	for _, k := range keys {
		if isSecretKey(k) {
			out[k] = redacted
			continue
		}
		out[k] = sanitizePlainText(headers[k])
	}
	b, err := json.Marshal(out)
	if err != nil {
		return redacted
	}
	return string(b)
}

// SanitizeDebugBody returns a debug-safe representation of an API body, bounded to
// MaxDebugBody bytes on a valid UTF-8 boundary after sanitization.
// When sensitive is true, it always returns "[redacted]".
// For valid JSON bodies (up to maxDebugSanitizeBytes), every object property whose key names
// a secret (via isSecretKey) is recursively replaced with "[redacted]" before any truncation.
// For malformed/non-JSON bodies and string values, JSON-like secret key-value pairs,
// bearer/basic tokens, udns_ API tokens, and complete or truncated PEM private keys are redacted.
func SanitizeDebugBody(body []byte, sensitive bool) string {
	if sensitive {
		return redacted
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	if len(trimmed) <= maxDebugSanitizeBytes {
		if out, ok := sanitizeJSONStreaming(trimmed, MaxDebugBody); ok {
			return out
		}
	}
	clipped := len(trimmed) > maxDebugSanitizeBytes
	sanitized := sanitizePlainText(string(clipUTF8Bytes(trimmed, maxDebugSanitizeBytes)))
	if clipped && len(sanitized) <= MaxDebugBody {
		return clipUTF8String(sanitized, MaxDebugBody-len(debugTruncatedSuffix)) + debugTruncatedSuffix
	}
	return truncateDebugBody(sanitized, MaxDebugBody)
}

var errDebugBodyLimit = errors.New("debug body limit reached")

type debugLimitWriter struct {
	buf   []byte
	limit int
}

func (w *debugLimitWriter) Write(p []byte) (int, error) {
	if len(w.buf) >= w.limit {
		return 0, errDebugBodyLimit
	}
	rem := w.limit - len(w.buf)
	if len(p) < rem {
		w.buf = append(w.buf, p...)
		return len(p), nil
	}
	w.buf = append(w.buf, p[:rem]...)
	return rem, errDebugBodyLimit
}

// sanitizeJSONStreaming redacts JSON bodies in a single streaming pass bounded to limit bytes
// of output without materializing an intermediate map/slice tree. Secret object properties are
// skipped in O(1) memory via Decoder.SkipValue and emitted as "[redacted]".
func sanitizeJSONStreaming(raw []byte, limit int) (string, bool) {
	dec := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true))
	// Capture up to limit + utf8.UTFMax + 1 bytes so a top-level value of exact length limit
	// (plus jsontext's trailing '\n') completes without triggering errDebugBodyLimit, while
	// any truncated output keeps complete UTF-8 sequences past limit.
	wLimit := limit + utf8.UTFMax + 1
	w := debugLimitWriter{
		buf:   make([]byte, 0, min(len(raw)+1, wLimit)),
		limit: wLimit,
	}
	enc := jsontext.NewEncoder(&w, jsontext.AllowDuplicateNames(true))

	finish := func() string {
		return truncateDebugBody(strings.TrimSuffix(string(w.buf), "\n"), limit)
	}
	writeTok := func(tok jsontext.Token) (done, ok bool) {
		err := enc.WriteToken(tok)
		if err == nil {
			return false, true
		}
		if errors.Is(err, errDebugBodyLimit) {
			return true, true
		}
		return false, false
	}

	topLevel := 0
	for {
		tok, err := dec.ReadToken()
		if errors.Is(err, io.EOF) {
			if topLevel != 1 {
				return "", false
			}
			return finish(), true
		}
		if err != nil || topLevel > 0 {
			return "", false
		}

		if tok.Kind() == '"' {
			depth := dec.StackDepth()
			isObjectKey := false
			if depth > 0 {
				kind, length := dec.StackIndex(depth)
				isObjectKey = kind == '{' && length%2 == 1
			}
			if isObjectKey {
				key := tok.String()
				outKey := key
				if len(outKey) > limit+utf8.UTFMax {
					outKey = clipUTF8String(outKey, limit+utf8.UTFMax)
				}
				done, ok := writeTok(jsontext.String(outKey))
				if !ok {
					return "", false
				}
				if done {
					return finish(), true
				}
				if isSecretKey(key) {
					if err := dec.SkipValue(); err != nil {
						return "", false
					}
					done, ok := writeTok(jsontext.String(redacted))
					if !ok {
						return "", false
					}
					if done {
						return finish(), true
					}
				}
			} else {
				clean := sanitizePlainText(tok.String())
				if len(clean) > limit+utf8.UTFMax {
					clean = clipUTF8String(clean, limit+utf8.UTFMax)
				}
				done, ok := writeTok(jsontext.String(clean))
				if !ok {
					return "", false
				}
				if done {
					return finish(), true
				}
			}
		} else {
			done, ok := writeTok(tok)
			if !ok {
				return "", false
			}
			if done {
				return finish(), true
			}
		}

		if dec.StackDepth() == 0 {
			topLevel++
		}
	}
}

func sanitizePlainText(s string) string {
	s = redactJSONLikeSecrets(s)
	s = pemPattern.ReplaceAllString(s, redacted)
	s = pemTruncatedPattern.ReplaceAllString(s, redacted)
	s = bearerPattern.ReplaceAllString(s, "$1 "+redacted)
	s = udnsTokenPattern.ReplaceAllString(s, "udns_"+redacted)
	return s
}

// redactJSONLikeSecrets scans s for JSON-style `"key": value` pairs (including malformed or
// truncated JSON) and replaces the value of any key matching isSecretKey with "[redacted]".
func redactJSONLikeSecrets(s string) string {
	if !strings.Contains(s, `"`) || !strings.Contains(s, ":") {
		return s
	}
	var out strings.Builder
	last := 0
	for i := 0; i < len(s); {
		if s[i] != '"' {
			i++
			continue
		}
		strEnd, closed := scanJSONString(s, i)
		if !closed {
			break
		}
		j := skipJSONSpace(s, strEnd)
		if j >= len(s) || s[j] != ':' {
			i = strEnd
			continue
		}
		key := decodeJSONKey(s[i:strEnd])
		afterColon := skipJSONSpace(s, j+1)
		if !isSecretKey(key) {
			i = afterColon
			continue
		}
		if afterColon >= len(s) {
			break
		}
		valEnd := scanJSONValue(s, afterColon)
		if valEnd <= afterColon {
			i = afterColon
			continue
		}
		if out.Len() == 0 {
			out.Grow(len(s))
		}
		out.WriteString(s[last:afterColon])
		out.WriteByte('"')
		out.WriteString(redacted)
		out.WriteByte('"')
		last = valEnd
		i = valEnd
	}
	if out.Len() == 0 {
		return s
	}
	out.WriteString(s[last:])
	return out.String()
}

func scanJSONString(s string, start int) (end int, closed bool) {
	for i := start + 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i + 1, true
		}
	}
	return len(s), false
}

func decodeJSONKey(quoted string) string {
	raw := quoted[1 : len(quoted)-1]
	if !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var decoded string
	if err := json.Unmarshal([]byte(quoted), &decoded); err == nil {
		return decoded
	}
	return raw
}

func skipJSONSpace(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

func scanJSONValue(s string, start int) int {
	if start >= len(s) {
		return start
	}
	switch s[start] {
	case '"':
		end, _ := scanJSONString(s, start)
		return end
	case '{', '[':
		depth := 0
		for i := start; i < len(s); {
			switch s[i] {
			case '"':
				end, _ := scanJSONString(s, i)
				i = end
			case '{', '[':
				depth++
				i++
			case '}', ']':
				depth--
				i++
				if depth == 0 {
					return i
				}
			default:
				i++
			}
		}
		return len(s)
	case ',', '}', ']':
		return start
	default:
		i := start
		for i < len(s) {
			switch s[i] {
			case ',', '}', ']', ' ', '\t', '\r', '\n':
				return i
			}
			i++
		}
		return len(s)
	}
}

func truncateDebugBody(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	if limit <= len(debugTruncatedSuffix) {
		return clipUTF8String(s, limit)
	}
	return clipUTF8String(s, limit-len(debugTruncatedSuffix)) + debugTruncatedSuffix
}

func clipUTF8String(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	if limit <= 0 {
		return ""
	}
	if !utf8.RuneStart(s[limit]) {
		for i := limit - 1; i >= 0 && limit-i < utf8.UTFMax; i-- {
			if utf8.RuneStart(s[i]) {
				if r, size := utf8.DecodeRuneInString(s[i:]); r != utf8.RuneError && i+size > limit {
					return s[:i]
				}
				break
			}
		}
	}
	return s[:limit]
}

func clipUTF8Bytes(b []byte, limit int) []byte {
	if len(b) <= limit {
		return b
	}
	if limit <= 0 {
		return nil
	}
	if !utf8.RuneStart(b[limit]) {
		for i := limit - 1; i >= 0 && limit-i < utf8.UTFMax; i-- {
			if utf8.RuneStart(b[i]) {
				if r, size := utf8.DecodeRune(b[i:]); r != utf8.RuneError && i+size > limit {
					return b[:i]
				}
				break
			}
		}
	}
	return b[:limit]
}

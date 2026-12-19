package log

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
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
	// Sensitive marks endpoints whose body may carry secrets (login, password, tokens, TSIG,
	// DNSSEC, backup). When true, Body is always omitted and logged as "[redacted]".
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
	bearerPattern    = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	pemPattern       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	udnsTokenPattern = regexp.MustCompile(`\budns_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b`)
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

// SanitizeDebugBody returns a debug-safe representation of an API body.
// When sensitive is true, it always returns "[redacted]".
// For JSON bodies, every object property whose key names a secret (via isSecretKey) is
// recursively replaced with "[redacted]". For non-JSON bodies and string values, bearer/basic
// tokens, udns_ API tokens, and PEM private keys are redacted.
func SanitizeDebugBody(body []byte, sensitive bool) string {
	if sensitive {
		return redacted
	}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	if json.Valid(trimmed) {
		var v any
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&v); err == nil {
			clean := sanitizeJSONValue(v)
			if out, err := json.Marshal(clean); err == nil {
				return string(out)
			}
		}
	}
	return sanitizePlainText(string(trimmed))
}

func sanitizeJSONValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSecretKey(k) {
				out[k] = redacted
			} else {
				out[k] = sanitizeJSONValue(val)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = sanitizeJSONValue(x[i])
		}
		return out
	case string:
		return sanitizePlainText(x)
	default:
		return v
	}
}

func sanitizePlainText(s string) string {
	s = pemPattern.ReplaceAllString(s, redacted)
	s = bearerPattern.ReplaceAllString(s, "$1 "+redacted)
	s = udnsTokenPattern.ReplaceAllString(s, "udns_"+redacted)
	return s
}

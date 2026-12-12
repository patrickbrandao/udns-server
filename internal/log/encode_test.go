package log

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestAppendJSONRecord(t *testing.T) {
	at := time.Date(2026, 12, 11, 9, 30, 1, 123456789, time.FixedZone("BRT", -3*3600))
	r := newRecord(TypeQuery, LevelInfo, at, "query answered",
		IP("source", netip.MustParseAddr("192.0.2.10")),
		Int("port", 53000),
		String("transport", "udp"),
		String("zone", "example.com."),
		String("name", "www.example.com."),
		String("qtype", "AAAA"),
		String("rcode", "NOERROR"),
		Uint64("size", 120),
		Duration("duration_ms", 1500*time.Microsecond),
		String("view", ""),
	)
	got := string(r.buf)
	wantPrefix := `{"time":"2026-12-11T12:30:01.123456Z","level":"info","type":"query","msg":"query answered","server":"ns1",`
	if !strings.HasPrefix(got, wantPrefix) {
		t.Fatalf("got  %s\nwant prefix %s", got, wantPrefix)
	}
	m := decode(t, got)
	checks := map[string]any{
		"source": "192.0.2.10", "port": 53000.0, "transport": "udp", "zone": "example.com.",
		"qtype": "AAAA", "rcode": "NOERROR", "size": 120.0, "duration_ms": 1.5, "view": "",
	}
	for k, want := range checks {
		if m[k] != want {
			t.Errorf("%s = %#v, want %#v", k, m[k], want)
		}
	}
}

func TestFieldKinds(t *testing.T) {
	ts := time.Date(2030, 1, 2, 3, 4, 5, 6, time.FixedZone("X", 3600))
	tests := []struct {
		f    Field
		want string
	}{
		{String("s", "a\"b"), `"a\"b"`},
		{Int("i", -7), `-7`},
		{Int64("i", math.MinInt64), `-9223372036854775808`},
		{Uint64("u", math.MaxUint64), `18446744073709551615`},
		{Float64("f", 0.25), `0.25`},
		{Float64("f", math.NaN()), `null`},
		{Float64("f", math.Inf(-1)), `null`},
		{Bool("b", true), `true`},
		{Bool("b", false), `false`},
		{Duration("d_ms", 2*time.Second), `2000`},
		{Time("t", ts), `"2030-01-02T02:04:05.000000006Z"`},
		{IP("ip", netip.MustParseAddr("2001:db8::1")), `"2001:db8::1"`},
		{IP("ip", netip.MustParseAddr("::ffff:192.0.2.1")), `"::ffff:192.0.2.1"`},
		{IP("ip", netip.MustParseAddr("fe80::1%eth0")), `"fe80::1%eth0"`},
		{IP("ip", netip.MustParseAddr("198.51.100.7")), `"198.51.100.7"`},
		{IP("ip", netip.Addr{}), `null`},
		{Err(errors.New("disk full")), `"disk full"`},
		{Err(nil), `null`},
		{NamedErr("cause", errors.New("x")), `"x"`},
	}
	for _, tt := range tests {
		got := string(appendValue(nil, &tt.f, MaxRecordSize))
		if got != tt.want {
			t.Errorf("%s: got %s, want %s", tt.f.Key, got, tt.want)
		}
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	const secret = "not-a-real-value-0123"
	r := newRecord(TypeSecurity, LevelWarn, time.Now(), "login failed",
		String("user", "alice"),
		String("password", secret),
		String("Admin_Password", secret),
		String("access_token", secret),
		String("group_secret", secret),
		String("Authorization", secret),
		String("tsig_private_key", secret),
		String("api_key", secret),
		String("set_cookie", secret),
		Int("token", 42),
		String("token_id", "tok-1"),
	)
	line := string(r.buf)
	if strings.Contains(line, secret) || strings.Contains(line, `"token":42`) {
		t.Fatalf("secret written: %s", line)
	}
	m := decode(t, line)
	if m["password"] != redacted || m["token"] != redacted || m["user"] != "alice" || m["token_id"] != "tok-1" {
		t.Errorf("unexpected record %v", m)
	}
}

func TestReservedKeys(t *testing.T) {
	r := newRecord(TypeService, LevelInfo, time.Now(), "real", String("msg", "fake"), String("time", "x"),
		String("server", "y"), String("level", "z"), String("type", "w"))
	m := decode(t, string(r.buf))
	if m["msg"] != "real" || m["_msg"] != "fake" || m["_time"] != "x" || m["_server"] != "y" ||
		m["level"] != "info" || m["_level"] != "z" || m["_type"] != "w" || m["type"] != "service" {
		t.Errorf("unexpected record %v", m)
	}
	if strings.Count(string(r.buf), `"msg"`) != 1 {
		t.Errorf("repeated key in %s", r.buf)
	}
}

func TestAppendJSONString(t *testing.T) {
	const bs = "\\"
	tests := map[string]string{
		"plain":            `"plain"`,
		"":                 `""`,
		"quote\" back\\":   `"quote\" back\\"`,
		"nl\ncr\rtab\t":    `"nl\ncr\rtab\t"`,
		"\x00\x01\x1f\x7f": `"\u0000\u0001\u001f` + "\x7f" + `"`,
		"ação ✓ 日本":        `"ação ✓ 日本"`,
		"bad\xffutf8\xc3":  `"bad` + escapedReplacement + `utf8` + escapedReplacement + `"`,
		"sep" + string(rune(lineSeparator)) + string(rune(paragraphSeparator)): `"sep` + bs + `u2028` + bs + `u2029"`,
		"<html>&": `"<html>&"`,
	}
	for in, want := range tests {
		if got := string(appendJSONString(nil, in)); got != want {
			t.Errorf("appendJSONString(%q) = %s, want %s", in, got, want)
		}
	}
}

// FuzzAppendJSONString checks that any string becomes valid JSON that decodes back to
// the same text, after invalid UTF-8 is replaced.
func FuzzAppendJSONString(f *testing.F) {
	for _, s := range []string{"", "a", "\"\\", "\x00\n", "\xff", "日本" + string(rune(lineSeparator)), "\xed\xa0\x80"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := appendJSONString(nil, s)
		if !utf8.Valid(out) {
			t.Fatalf("invalid UTF-8: %q", out)
		}
		var back string
		if err := json.Unmarshal(out, &back); err != nil {
			t.Fatalf("invalid JSON %q: %v", out, err)
		}
		if want := replaceInvalid(s); back != want {
			t.Fatalf("decoded %q, want %q", back, want)
		}
	})
}

// replaceInvalid replaces each invalid UTF-8 byte of s with U+FFFD.
func replaceInvalid(s string) string {
	var b strings.Builder
	for _, r := range s {
		b.WriteRune(r) // range yields U+FFFD for each invalid byte
	}
	return b.String()
}

func TestIsSecretKey(t *testing.T) {
	for key, want := range map[string]bool{
		"password": true, "PASSWORD": true, "new_passwd": true, "secret": true, "x_secret": true,
		"bearer_token": true, "cookie": true, "pw": false, "user": false, "token_id": false, "": false,
		"secretary": false, "keys": false, "key_id": false, "zone": false, "name": false,
		"password_hash": true, "passphrase": true, "pwd": true, "secret_key": true, "tokens": true,
		"cookies": true, "session": true, "session_id": true, "privatekey": true, "private-key": true,
		"PrivateKey": true, "apikey": true, "x-api-key": true, "key": true, "tsig_key": true,
		"master_key": true, "dnssec_key": true, "credentials": true, "Set-Cookie": true,
		"PASSWORD_CHANGED_AT": true, "private.key": true, "api key": true, "client_secret": true,
		strings.Repeat("a", maxSecretKey): false, strings.Repeat("a", maxSecretKey+1): true,
		strings.Repeat("_", 300) + "user": false,
	} {
		if got := isSecretKey(key); got != want {
			t.Errorf("isSecretKey(%q) = %v, want %v", key, got, want)
		}
	}
}

package log

import (
	"encoding/json"
	"errors"
	"math"
	"net/netip"
	"slices"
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
		"<html>&":   `"<html>&"`,
		"rep\ufffd": `"rep` + escapedReplacement + `"`,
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

// TestIsSecretKey checks the redaction by key name. Keys are compared word by word, so
// that dnskey or monkey are not taken for a key, and facts about a secret, such as its
// ID or tag, are not redacted.
func TestIsSecretKey(t *testing.T) {
	secret := []string{
		// Redacted since the first version.
		"password", "PASSWORD", "new_passwd", "secret", "x_secret", "bearer_token", "cookie",
		"password_hash", "passphrase", "pwd", "secret_key", "tokens", "cookies", "session",
		"session_id", "sessionId", "SessionID", "privatekey", "private-key", "PrivateKey", "apikey",
		"x-api-key", "key", "tsig_key", "master_key", "dnssec_key", "credentials", "Set-Cookie",
		"PASSWORD_CHANGED_AT", "private.key", "api key", "client_secret", "access_token", "Authorization",
		"group_secret", "tsig_private_key", "api_key", "set_cookie", "token", "Admin_Password",
		"userpassword", "clientsecret", "accesstoken", "csrf", "csrf_token", "APIKey", "user:password",
		// Added by the review of task 015.
		"secret_value", "secret_b64", "secret_hash", "token_value", "token_hash", "token_plain",
		"key_data", "key_material", "key_hex", "cookie_value", "auth", "basic_auth", "auth_header",
		"jwt", "otp", "totp", "pin", "hmac", "private", "seed", "pass", "sid", "xsrf",
		// Longer than any real key: more than 128 letters and digits, in any script and
		// in any number of words.
		strings.Repeat("a", 129), strings.Repeat("a_", 129), strings.Repeat("é", 129), strings.Repeat("1", 129),
	}
	// pw was public until the review of task 024, which made it a secret (TestSecretNamesOfReview024).
	public := []string{
		"", "user", "zone", "name", "secretary", "token_id", "key_id", "key_tag", "zone_key_tag",
		"session_count", "key_name", "tsig_key_name", "dnskey", "cdnskey", "monkey", "hockey",
		"has_password", "password_changed", "password_age_days", "credential_id", "signature", "sig",
		"mac", "possession", "spin", "bypass", "compass", "ping", "busid", "seeds_count",
		strings.Repeat("a", 128), strings.Repeat("a_", 128), strings.Repeat("é", 128), strings.Repeat("1", 128),
		strings.Repeat("_", 300) + "user",
	}
	for _, key := range secret {
		if !isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = false, want true", key)
		}
	}
	// keys joined the secret words once cmd/udns-server renamed its field keys to
	// settings (task 029); facts about keys stay visible.
	t.Run("keys", func(t *testing.T) {
		for _, key := range []string{"keys", "api_keys", "apiKeys", "ApiKeys", "ssh_keys", "keys_data", "x-api-keys"} {
			if !isSecretKey(key) {
				t.Errorf("isSecretKey(%q) = false, want true", key)
			}
		}
		for _, key := range []string{"keytag", "key_tag", "key_id", "dnskey", "monkey", "keys_count", "keys_age_days", "settings"} {
			if isSecretKey(key) {
				t.Errorf("isSecretKey(%q) = true, want false", key)
			}
		}
	})
	for _, key := range public {
		if isSecretKey(key) {
			t.Errorf("isSecretKey(%q) = true, want false", key)
		}
	}
}

// TestReplacementKeysUnique checks that keys that decode to the same text, such as an
// invalid byte and U+FFFD, are told apart by their written form.
func TestReplacementKeysUnique(t *testing.T) {
	r := newRecord(TypeService, LevelInfo, time.Unix(0, 0), "m",
		String("\xff", "a"), String("\ufffd", "b"), String("\xfe", "c"),
		String("x\xffy", "d"), String("x\ufffdy", "e"), String("x\xc3y", "f"))
	checkUnique(t, r.buf)
	if n := len(objectKeys(t, r.buf)); n != 11 {
		t.Errorf("%d keys in %s", n, r.buf)
	}
}

// TestSecretNamesOfReview024 checks the names of the review of task 024: plausible names
// of secrets that were written as they are, and names that only say something about a
// secret, useful to diagnose, that were redacted. Names that were right stay so.
func TestSecretNamesOfReview024(t *testing.T) {
	secret := map[string][]string{
		// Compounds without a separator that end in key or keys.
		"ends in key": {"privkey", "tsigkey", "masterkey", "backupkey", "accesskey", "s3key", "apikeys", "passkey", "AccessKey"},
		// An acronym followed by a lower case word.
		"acronym": {"TSIGkey", "APIkey", "SESSIONid", "AUTHheader", "PINcode", "OTPcode", "TOKENS"},
		// A digit at the end of a word.
		"digits": {"key1", "token1", "secret2", "password2", "pin4", "api_key2"},
		// Secret words and codes added by the review.
		"words": {
			"pem", "creds", "cred", "psk", "pw", "user_pw", "passcode", "sessions", "recovery_code", "invite_code",
			"reset_code", "otp_code", "verification_code", "session_ticket", "otpcode", "recoverycode", "backup_codes",
			"session_ids",
		},
		// Redacted before, and still: the last word does not make the value harmless.
		"still redacted": {
			"key", "keys", "api_keys", "apiKeys", "tsigKey", "pin", "password_hash", "token_prefix", "key_data",
			"key_value", "token_value", "password_new", "secret_key", "key_set", "keys_set", "tsig_key_set",
		},
	}
	visible := map[string][]string{
		// A last word that says something about the secret (item 4 of the review).
		"facts": {
			"key_file", "https.key_file", "key_algorithm", "key_type", "key_size", "key_bits", "key_state",
			"key_created", "key_usage", "auth_method", "auth_result", "auth_failed", "auth_ok", "auth_zone",
			"token_expires", "token_scope", "token_last_used", "password_set", "password_expired",
			"secret_version", "session_expires", "private_ip", "pass_through", "token_kind", "token_expiry",
			"private_ipv6", "keyFile", "TSIGKeyFile", "secret_key_file",
		},
		// Visible before, and still.
		"still visible": {
			"keytag", "key_tag", "key_id", "dnskey", "DNSKEY", "dnskeys", "cdnskey", "monkey", "hotkey", "turkey",
			"rcode", "hash", "code", "error_code", "status_code", "keys_count", "keys_age_days", "settings",
			"signature", "sig", "mac", "keyboard", "author", "authority", "authoritative", "keyTag",
			"TSIGKeyName", "tsig_key_name", "IPv4", "IDs",
		},
	}
	for group, keys := range secret {
		for _, key := range keys {
			if !isSecretKey(key) {
				t.Errorf("%s: isSecretKey(%q) = false, want true", group, key)
			}
		}
	}
	for group, keys := range visible {
		for _, key := range keys {
			if isSecretKey(key) {
				t.Errorf("%s: isSecretKey(%q) = true, want false", group, key)
			}
		}
	}
}

// docList returns the words, between backquotes, of the item of docs/logging.md that
// starts with "- label:", which may take several lines.
func docList(t *testing.T, doc, label string) []string {
	t.Helper()
	lines := strings.Split(doc, "\n")
	for i, l := range lines {
		if !strings.HasPrefix(l, "- "+label+":") {
			continue
		}
		item := l
		for _, next := range lines[i+1:] {
			if !strings.HasPrefix(next, "  ") {
				break
			}
			item += next
		}
		var words []string
		parts := strings.Split(item, "`")
		for j := 1; j < len(parts); j += 2 {
			words = append(words, parts[j])
		}
		return words
	}
	t.Fatalf("docs/logging.md has no list %q", label)
	return nil
}

// TestRedactionListsInDocs checks that each list of the redaction in docs/logging.md is
// the list of the code, word for word: every word of the code is in its list of the page,
// and the page lists no word that the code does not have.
func TestRedactionListsInDocs(t *testing.T) {
	doc := readDoc(t)
	for label, list := range map[string][]string{
		"secret words": secretWords, "secret endings": secretEndings, "secret parts": secretParts,
		"key exceptions": keyExceptions, "code words": codeWords, "flag words": flagWords,
		"value words": valueWords, "fact words": aboutWords, "key fact words": keyAboutWords,
		"fact pairs": aboutPairs, "visible names": visibleNames,
		"words that only help to split glued names": joinWords,
	} {
		if got := docList(t, doc, label); !slices.Equal(got, list) {
			t.Errorf("%s: docs/logging.md lists\n%q\nthe code has\n%q", label, got, list)
		}
	}
}

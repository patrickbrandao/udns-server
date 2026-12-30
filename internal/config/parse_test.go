package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	good := map[string]time.Duration{
		"1s": time.Second, "30m": 30 * time.Minute, "24h": 24 * time.Hour, "90d": 90 * day,
		"1h30m": 90 * time.Minute, "1d12h": 36 * time.Hour, "0d1s": time.Second,
	}
	for in, want := range good {
		got, err := parseDuration(in)
		if err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	bad := map[string]string{
		"": "empty duration", "30": "invalid duration", "m": "invalid duration", "1.5h": "unknown unit",
		"1w": "unknown unit", "-1d": "invalid duration", "0s": "greater than zero", "1 h": "unknown unit",
		"9223372036854775807s": "too long", "106751d106751d": "too long",
	}
	for in, msg := range bad {
		if _, err := parseDuration(in); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("parseDuration(%q) error = %v, want %q", in, err, msg)
		}
	}
}

func TestParseDurationRange(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"1h": time.Hour, "60m": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour, "1d": 24 * time.Hour,
	} {
		got, err := parseDurationRange(in, time.Hour, 24*time.Hour)
		if err != nil || got != want {
			t.Errorf("parseDurationRange(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for in, msg := range map[string]string{
		"0s":     "greater than zero",
		"59m59s": "the duration is out of range; use a duration from 1h to 24h",
		"24h1s":  "the duration is out of range; use a duration from 1h to 24h",
		"2d":     "the duration is out of range; use a duration from 1h to 24h",
		"bad":    "invalid duration",
	} {
		if _, err := parseDurationRange(in, time.Hour, 24*time.Hour); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("parseDurationRange(%q) error = %v, want %q", in, err, msg)
		}
	}
}

func TestFormatDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0: "0s", time.Second: "1s", 90 * time.Second: "90s", time.Minute: "1m", time.Hour: "1h", day: "24h",
		2 * day: "2d", 36 * time.Hour: "36h", 365 * day: "365d",
	} {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestParseSize(t *testing.T) {
	good := map[string]int64{"1B": 1, "512KB": 512 << 10, "100MB": 100 << 20, "1GB": 1 << 30, "2tb": 2 << 40, "1gb": 1 << 30}
	for in, want := range good {
		got, err := parseSize(in)
		if err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "1", "GB", "0MB", "-1MB", "+1MB", "1.5GB", "1PB", "1 GB"} {
		if _, err := parseSize(in); err == nil || !strings.Contains(err.Error(), "invalid size") {
			t.Errorf("parseSize(%q) error = %v", in, err)
		}
	}
	if _, err := parseSize("99999999999TB"); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("huge size error = %v", err)
	}
}

func TestFormatSize(t *testing.T) {
	for n, want := range map[int64]string{0: "0B", 1: "1B", 1500: "1500B", 1 << 10: "1KB", 3 << 20: "3MB", 1 << 30: "1GB", 1 << 40: "1TB"} {
		if got := formatSize(n); got != want {
			t.Errorf("formatSize(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestValidHostname(t *testing.T) {
	for _, s := range []string{"a", "ns1", "ns1.example.net", "ns1.example.net.", "a-b.c", "0abc", strings.Repeat("a", 63)} {
		if !validHostname(s) {
			t.Errorf("validHostname(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".", "-a", "a-", "a..b", "a_b", "a b", strings.Repeat("a", 64), strings.Repeat("a.", 127) + "aa"} {
		if validHostname(s) {
			t.Errorf("validHostname(%q) = true", s)
		}
	}
}

func TestSplitHostPort(t *testing.T) {
	for _, s := range []string{":53", "0.0.0.0:53", "[::]:53", "[2001:db8::1]:65535", "localhost:1", "ns1.example.net:2054"} {
		if _, _, err := splitHostPort(s); err != nil {
			t.Errorf("splitHostPort(%q): %v", s, err)
		}
	}
	bad := map[string]string{
		"53": "use host:port", ":0": "port must be", ":65536": "port must be", ":http": "port must be",
		"bad_host:53": "neither an IP address", "[fe80::1%eth0]:53": "zones are not supported", "::1:53": "use host:port",
	}
	for in, msg := range bad {
		if _, _, err := splitHostPort(in); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("splitHostPort(%q) error = %v, want %q", in, err, msg)
		}
	}
}

func TestParsePrefix(t *testing.T) {
	for in, want := range map[string]string{
		"192.0.2.7/24": "192.0.2.0/24", "10.0.0.1": "10.0.0.1/32", "2001:db8::1": "2001:db8::1/128",
		"::ffff:192.0.2.1": "192.0.2.1/32", "2001:db8::/32": "2001:db8::/32",
		"::ffff:192.0.2.0/120": "192.0.2.0/24", "::ffff:0.0.0.0/96": "0.0.0.0/0", "::ffff:192.0.2.1/64": "::/64",
	} {
		got, err := parsePrefix(in)
		if err != nil || got.String() != want {
			t.Errorf("parsePrefix(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", "x", "10.0.0.0/33", "fe80::1%eth0", "10.0.0.0/"} {
		if _, err := parsePrefix(in); err == nil {
			t.Errorf("parsePrefix(%q) accepted", in)
		}
	}
}

func TestParseClock(t *testing.T) {
	for in, want := range map[string]string{"00:00": "00:00", "03:00": "03:00", "23:59": "23:59", "09:05": "09:05"} {
		got, err := parseClock(in)
		if err != nil || got.String() != want {
			t.Errorf("parseClock(%q) = %v, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "3:00", "24:00", "12:60", "12-00", "ab:cd", "123:00", "-1:00"} {
		if _, err := parseClock(in); err == nil {
			t.Errorf("parseClock(%q) accepted", in)
		}
	}
}

func TestDecodeKey(t *testing.T) {
	for _, in := range []string{
		testBackupKey,
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
		"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
		"_-_-AwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
	} {
		if b, err := decodeKey(in); err != nil || len(b) != 32 {
			t.Errorf("decodeKey(%q) = %x, %v", in, b, err)
		}
	}
	bad := map[string]string{
		"AAEC":                    "has 3 bytes",
		"not base64!":             "neither 64 hexadecimal digits nor base64",
		testBackupKey[:62] + "zz": "has 48 bytes",
	}
	for in, msg := range bad {
		_, err := decodeKey(in)
		if err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("decodeKey(%q) error = %v, want %q", in, err, msg)
		}
		if err != nil && strings.Contains(err.Error(), in) {
			t.Errorf("the error shows the key: %v", err)
		}
	}
}

func TestSmallParsers(t *testing.T) {
	if _, err := parseURL("https://"); err == nil {
		t.Error("parseURL accepted a URL without host")
	}
	if _, err := parseURL("://x"); err == nil {
		t.Error("parseURL accepted an invalid URL")
	}
	for _, s := range []string{"a@b@c", "@b", "a@", "a b@c", "<a@b>"} {
		if _, err := parseEmail(s); err == nil {
			t.Errorf("parseEmail(%q) accepted", s)
		}
	}
	for _, s := range []string{"tls://host", "udp://:514", "syslog.example.net:514"} {
		if _, _, err := parseSyslogAddress(s); err == nil {
			t.Errorf("parseSyslogAddress(%q) accepted", s)
		}
	}
	if got := splitList(" a, ,b ,"); strings.Join(got, "|") != "a|b" {
		t.Errorf("splitList = %q", got)
	}
	if _, err := checkUsername(strings.Repeat("a", 65)); err == nil {
		t.Error("checkUsername accepted 65 characters")
	}
	for _, s := range []string{"ab", strings.Repeat("a", 64), "-ab", "ab-", "Ab1"} {
		if _, err := checkBucket(s); err == nil {
			t.Errorf("checkBucket(%q) accepted", s)
		}
	}
	if got, err := checkS3Prefix("/"); err != nil || got != "" {
		t.Errorf("checkS3Prefix(/) = %q, %v", got, err)
	}
	if _, err := checkS3Prefix("a//b"); err == nil {
		t.Error("checkS3Prefix accepted an empty part")
	}
	if got := (ClockTime{Hour: 7, Minute: 5}).String(); got != "07:05" {
		t.Errorf("ClockTime = %s", got)
	}
}

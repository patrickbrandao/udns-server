package log

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// leakMarker is the value given to every field that names a secret. It must not reach
// any destination.
const leakMarker = "not-a-real-value-0123"

// secretFields are fields that name secrets, the old names and the ones added by the
// reviews of tasks 015 and 024, and fields about secrets that stay visible.
func secretFields() []Field {
	var f []Field
	for _, key := range []string{
		"password", "Admin_Password", "access_token", "group_secret", "Authorization", "tsig_private_key",
		"api_key", "set_cookie", "session_id", "csrf_token", "token_value", "secret_b64", "key_material",
		"auth", "basic_auth", "auth_header", "jwt", "otp", "totp", "pin", "hmac", "private", "seed",
		"pass", "sid", "xsrf",
		// Added by the review of task 024. The record stays small enough for four of them
		// to fit in the receive buffer of a local datagram socket on macOS (4 KiB).
		"privkey", "TSIGkey", "recovery_code",
	} {
		f = append(f, String(key, leakMarker))
	}
	return append(f, String("key_id", "kid-1"), String("key_tag", "12345"), String("key_file", "tsig.key"))
}

// readOctetFrames reads n raw frames of RFC 6587 octet counting.
func readOctetFrames(t *testing.T, c net.Conn, n int) []string {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(waitTimeout))
	r := bufio.NewReader(c)
	var frames []string
	for range n {
		size, err := r.ReadString(' ')
		if err != nil {
			t.Fatal(err)
		}
		length, err := strconv.Atoi(strings.TrimSuffix(size, " "))
		if err != nil {
			t.Fatalf("bad frame length %q", size)
		}
		msg := make([]byte, length)
		if _, err := io.ReadFull(r, msg); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, string(msg))
	}
	return frames
}

// TestNoSecretInAnyDestination sends records of the four types, debug included, to the
// four destinations, and reads what reached each one: no secret value is there, and
// the fields that name secrets are redacted (specs/014).
func TestNoSecretInAnyDestination(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(shortTempDir(t), "log.sock")
	local, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = local.Close() }()
	ln, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := acceptOne(t, ln)
	stdout := newCollector()
	all := []Destination{DestFile, DestSyslog, DestSyslogRemote, DestStdout}
	l, err := New(Options{
		Server: "ns1", Level: LevelDebug,
		Service: all, Query: all, Debug: all, Security: all,
		File:   FileOptions{Dir: dir},
		Syslog: SyslogOptions{Path: sock},
		Remote: RemoteOptions{Address: "tcp://" + ln.Addr().String()},
		Stdout: stdout,

		syslogTimeout: waitTimeout,
	})
	if err != nil {
		t.Fatal(err)
	}
	l.Info("service record", secretFields()...)
	l.Log(TypeQuery, LevelInfo, "query record", secretFields()...)
	l.Log(TypeDebug, LevelDebug, "debug record", secretFields()...)
	l.Security(LevelWarn, "security record", secretFields()...)

	got := map[Destination][]string{DestStdout: stdout.wait(t, 4)}
	got[DestSyslogRemote] = readOctetFrames(t, waitConn(t, accepted), 4)
	_ = local.SetReadDeadline(time.Now().Add(waitTimeout))
	buf := make([]byte, 1<<16)
	for range 4 {
		n, err := local.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		got[DestSyslog] = append(got[DestSyslog], string(buf[:n]))
	}
	shutdown(t, l, waitTimeout)
	for _, name := range []string{"service.log", "query.log", "debug.log"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		got[DestFile] = append(got[DestFile], strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")...)
	}

	for _, d := range all {
		msgs := got[d]
		if len(msgs) != 4 {
			t.Errorf("%s: %d records, want 4", d, len(msgs))
		}
		types := map[string]bool{}
		for _, msg := range msgs {
			if strings.Contains(msg, leakMarker) {
				t.Errorf("%s: secret written: %s", d, msg)
				continue
			}
			rec := decode(t, msg[strings.IndexByte(msg, '{'):])
			typ, _ := rec["type"].(string)
			types[typ] = true
			for _, f := range secretFields() {
				want := any(redacted)
				if f.str != leakMarker {
					want = f.str
				}
				if rec[f.Key] != want {
					t.Errorf("%s: %s = %v, want %v", d, f.Key, rec[f.Key], want)
				}
			}
		}
		if len(types) != 4 {
			t.Errorf("%s: types %v", d, types)
		}
	}
	if s := l.Stats(); s.General.Dropped != 0 || s.Security.Dropped != 0 {
		t.Errorf("stats %+v", s)
	}
}

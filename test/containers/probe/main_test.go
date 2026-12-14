package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// find returns the first record with the given check and path.
func find(t *testing.T, recs []record, check, path string) record {
	t.Helper()
	for _, r := range recs {
		if r.Check == check && r.Path == path {
			return r
		}
	}
	t.Fatalf("no record %s %s in %+v", check, path, recs)
	return record{}
}

func decode(t *testing.T, out []byte) []record {
	t.Helper()
	var recs []record
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var r record
		if err := dec.Decode(&r); err != nil {
			t.Fatalf("output is not JSON lines: %v\n%s", err, out)
		}
		recs = append(recs, r)
	}
	return recs
}

// scratch returns an environment rooted in a scratch tree, so that no test walks or
// writes the file system of the machine.
func scratch(t *testing.T) env {
	t.Helper()
	root := tree(t)
	return env{root: root, proc: "/proc", cgroup: filepath.Join(root, "cgroup"),
		ca: filepath.Join(root, "ca.crt"), self: script(t, "exit 0"), timeout: 5 * time.Second}
}

func TestRunUsage(t *testing.T) {
	e := scratch(t)
	for _, args := range [][]string{nil, {"bogus"}, {"proc"}, {"proc", "x"}, {"proc", "1", "2"}} {
		var out, errOut bytes.Buffer
		if code := run(e, args, &out, &errOut); code != 2 {
			t.Errorf("run(%q) = %d, want 2", args, code)
		}
		if errOut.Len() == 0 {
			t.Errorf("run(%q) printed no usage error", args)
		}
	}
	var out bytes.Buffer
	if code := run(e, []string{"noop"}, &out, &out); code != 0 || out.Len() != 0 {
		t.Errorf("noop = %d, %q; want 0 and no output", code, out.String())
	}
}

func TestRunProc(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(scratch(t), []string{"proc", strconv.Itoa(os.Getpid())}, &out, &errOut); code != 0 {
		t.Fatalf("proc = %d: %s", code, errOut.String())
	}
	recs := decode(t, out.Bytes())
	if runtime.GOOS != "linux" {
		if len(recs) == 0 || recs[0].OK {
			t.Errorf("without /proc, the first record must report the error: %+v", recs)
		}
		return
	}
	uid := find(t, recs, "status", "Uid")
	if !uid.OK || !strings.HasPrefix(uid.Value, strconv.Itoa(os.Getuid())+" ") {
		t.Errorf("Uid = %+v, want the uid of the test %d", uid, os.Getuid())
	}
	root := find(t, recs, "mount", "/")
	if !root.OK || root.Value == "" {
		t.Errorf("root mount = %+v", root)
	}
	if r := find(t, recs, "limit", "nofile"); !r.OK || len(strings.Fields(r.Value)) != 2 {
		t.Errorf("nofile = %+v", r)
	}
	if c := find(t, recs, "cmdline", filepath.Join("/proc", strconv.Itoa(os.Getpid()))); !c.OK || c.Value == "" {
		t.Errorf("cmdline = %+v", c)
	}
}

func TestRunScan(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(scratch(t), []string{"scan", "localhost"}, &out, &errOut); code != 0 {
		t.Fatalf("scan = %d: %s", code, errOut.String())
	}
	recs := decode(t, out.Bytes())
	id := find(t, recs, "identity", "")
	if !strings.HasPrefix(id.Value, "uid="+strconv.Itoa(os.Getuid())+" ") {
		t.Errorf("identity = %+v", id)
	}
	if r := find(t, recs, "resolve", "localhost"); !r.OK {
		t.Errorf("localhost does not resolve: %+v", r)
	}
	// On Linux the scan runs the IPC checks, and does not only report that it did not (task 066).
	sysv := ""
	if runtime.GOOS == "linux" {
		sysv = "shmget"
	}
	for _, r := range []record{find(t, recs, "mqueue", ""), find(t, recs, "sysv", sysv)} {
		if tested := !strings.HasPrefix(r.Detail, notTested); tested != (runtime.GOOS == "linux") {
			t.Errorf("IPC tested by the scan on %s = %v: %+v", runtime.GOOS, tested, r)
		}
	}
	find(t, recs, "mode", "/etc")
	if r := find(t, recs, "write", "/rw"); !r.OK {
		t.Errorf("/rw = %+v", r)
	}
	if code := run(scratch(t), []string{"scan"}, failWriter{}, &errOut); code != 1 {
		t.Errorf("scan with a failing output = %d, want 1", code)
	}
}

func TestScanRefusesTheMachine(t *testing.T) {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		t.Skip("running in a Docker container")
	}
	e := scratch(t)
	e.root = "/"
	var out, errOut bytes.Buffer
	if code := run(e, []string{"scan"}, &out, &errOut); code != 2 || out.Len() != 0 {
		t.Errorf("scan outside a container = %d, %q; want 2 and no output", code, out.String())
	}
}

func TestDefaultEnv(t *testing.T) {
	e := defaultEnv()
	if e.root != "/" || e.proc != "/proc" || e.ca != caFile || e.self == "" {
		t.Errorf("defaultEnv = %+v", e)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestWriteRecordsError(t *testing.T) {
	if err := writeRecords(failWriter{}, []record{{Check: "x"}}); err == nil {
		t.Fatal("writeRecords ignored a write error")
	}
}

func TestParseStatus(t *testing.T) {
	in := "Name:\tudns-server\nUid:\t10001\t10001\t10001\t10001\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nbroken line\n"
	got := parseStatus(strings.NewReader(in))
	want := map[string]string{"Name": "udns-server", "Uid": "10001 10001 10001 10001", "CapEff": "0000000000000000", "NoNewPrivs": "1"}
	if len(got) != len(want) {
		t.Fatalf("parseStatus = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
}

func TestParseLimits(t *testing.T) {
	in := strings.Join([]string{
		"Limit                     Soft Limit           Hard Limit           Units     ",
		"Max cpu time              unlimited            unlimited            seconds   ",
		"Max processes             unlimited            unlimited            processes ",
		"Max open files            4096                 8192                 files     ",
		"Max open filesx           1                    2                    files     ",
	}, "\n")
	got := parseLimits(strings.NewReader(in))
	if got["Max open files"] != "4096 8192" || got["Max processes"] != "unlimited unlimited" || len(got) != 2 {
		t.Errorf("parseLimits = %v", got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "limits")
	if err := os.WriteFile(path, []byte(in), 0o644); err != nil {
		t.Fatal(err)
	}
	recs := limitRecords(path)
	if len(recs) != 2 || recs[0] != (record{Check: "limit", Path: "nofile", OK: true, Value: "4096 8192"}) || !recs[1].OK {
		t.Errorf("limitRecords = %+v", recs)
	}
	if err := os.WriteFile(path, []byte("Max open files 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if recs := limitRecords(path); recs[0].OK || recs[0].Detail == "" {
		t.Errorf("a short line = %+v", recs)
	}
	if recs := limitRecords(filepath.Join(dir, "nonexistent")); len(recs) != 2 || recs[0].OK || recs[1].OK {
		t.Errorf("a missing file = %+v", recs)
	}
}

func TestParseMountinfo(t *testing.T) {
	in := strings.Join([]string{
		"600 500 0:50 / / ro,relatime master:1 - overlay overlay rw,lowerdir=/a",
		"601 600 0:51 / /run rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=16384k",
		`602 600 0:52 / /a\040b rw - tmpfs tmpfs`,
		"603 600 0:53 / /odd rw shared:2 master:3",
		"short",
	}, "\n")
	got := parseMountinfo(strings.NewReader(in))
	if len(got) != 3 {
		t.Fatalf("parseMountinfo = %+v, want 3 mounts", got)
	}
	if got[0] != (mount{point: "/", options: "ro,relatime", fstype: "overlay", super: "rw,lowerdir=/a"}) {
		t.Errorf("root = %+v", got[0])
	}
	if got[1].point != "/run" || !strings.Contains(got[1].options, "noexec") || got[1].fstype != "tmpfs" {
		t.Errorf("/run = %+v", got[1])
	}
	if got[2].point != "/a b" || got[2].super != "" {
		t.Errorf("escaped mount point = %+v", got[2])
	}
}

func TestUnescapeMount(t *testing.T) {
	for in, want := range map[string]string{
		"/plain":    "/plain",
		`/a\040b`:   "/a b",
		`/tab\011`:  "/tab\t",
		`/bad\09x`:  `/bad\09x`,
		`/short\04`: `/short\04`,
	} {
		if got := unescapeMount(in); got != want {
			t.Errorf("unescapeMount(%q) = %q, want %q", in, got, want)
		}
	}
}

// tree builds a scratch tree with a writable folder, a read-only folder, a read-only file
// and a symbolic link.
func tree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"rw", "ro", "skip"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "rw", "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "ro", "file"), []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/nonexistent", filepath.Join(root, "rw", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(root, "ro"), 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "ro"), 0o755) })
	return root
}

func TestWalkWrites(t *testing.T) {
	root := tree(t)
	recs := walkWrites(root, []string{"/skip"}, 100)
	for _, p := range []string{"/", "/rw", "/rw/file"} {
		if r := find(t, recs, "write", p); !r.OK {
			t.Errorf("%s not writable: %+v", p, r)
		}
	}
	if os.Getuid() != 0 {
		for _, p := range []string{"/ro", "/ro/file"} {
			if r := find(t, recs, "write", p); r.OK {
				t.Errorf("%s writable: %+v", p, r)
			}
		}
	}
	for _, r := range recs {
		if r.Path == "/skip" || r.Path == "/rw/link" {
			t.Errorf("unexpected record %+v", r)
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, "rw"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Errorf("the walk left files behind: %v", entries)
	}

	// The same folder by other names: TMPDIR may end in a slash, or have two together.
	parent, name := filepath.Split(root)
	for _, other := range []string{root + "/", parent + "/" + name, parent + "./" + name, root + "/../" + name} {
		if again := walkWrites(other, []string{"/skip"}, 100); !reflect.DeepEqual(again, recs) {
			t.Errorf("root %s: %+v, want %+v", other, again, recs)
		}
	}

	limited := walkWrites(root, nil, 2)
	if r := limited[len(limited)-1]; r.Check != "walk" || !strings.Contains(r.Detail, "stopped after 2") {
		t.Errorf("limit not reported: %+v", limited)
	}

	missing := walkWrites(filepath.Join(root, "nonexistent"), nil, 10)
	if len(missing) == 0 || missing[0].Check != "list" || missing[0].OK {
		t.Errorf("missing root not reported: %+v", missing)
	}
}

func TestWalkUnreadableFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every folder")
	}
	root := t.TempDir()
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	recs := walkWrites(root, nil, 10)
	if r := find(t, recs, "list", "/locked"); r.OK || r.Detail == "" {
		t.Errorf("unreadable folder = %+v", r)
	}
}

func script(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "probe.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestTryExec(t *testing.T) {
	dir := t.TempDir()
	if r := tryExec(dir, "/d", script(t, `[ "$1" = noop ]`), 10*time.Second); !r.OK {
		t.Errorf("exec of a script failed: %+v", r)
	}
	if r := tryExec(dir, "/d", script(t, "echo broken; exit 3"), 10*time.Second); r.OK || !strings.Contains(r.Detail, "broken") {
		t.Errorf("failing program = %+v", r)
	}
	if r := tryExec(dir, "/d", "", time.Second); r.OK {
		t.Errorf("unknown program = %+v", r)
	}
	if r := tryExec(dir, "/d", filepath.Join(dir, "nonexistent"), time.Second); r.OK || !strings.HasPrefix(r.Detail, "copy:") {
		t.Errorf("missing program = %+v", r)
	}
	if r := tryExec(filepath.Join(dir, "nonexistent"), "/d", script(t, "exit 0"), time.Second); r.OK || !strings.HasPrefix(r.Detail, "copy:") {
		t.Errorf("missing folder = %+v", r)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("tryExec left files behind: %v", entries)
	}
}

func TestExecRecords(t *testing.T) {
	root := tree(t)
	e := env{root: root, self: script(t, "exit 0"), timeout: 10 * time.Second}
	writes := walkWrites(root, nil, 100)
	// /skip is a mount point; /rw has a writable parent, so it is not tried.
	recs := execRecords(e, writes, []mount{{point: "/skip"}})
	got := map[string]bool{}
	for _, r := range recs {
		got[r.Path] = r.OK
	}
	if len(got) != 2 || !got["/"] || !got["/skip"] {
		t.Errorf("execRecords = %+v, want / and /skip", recs)
	}
}

func TestModeRecord(t *testing.T) {
	root := tree(t)
	if r := modeRecord(root, "/ro"); !r.OK || !strings.HasPrefix(r.Value, "0555 ") || !strings.HasSuffix(r.Value, " dir") {
		t.Errorf("/ro = %+v", r)
	}
	if r := modeRecord(root, "/ro/file"); !strings.HasPrefix(r.Value, "0444 ") || !strings.HasSuffix(r.Value, " file") {
		t.Errorf("/ro/file = %+v", r)
	}
	if r := modeRecord(root, "/rw/link"); !strings.HasSuffix(r.Value, " symlink") {
		t.Errorf("/rw/link = %+v", r)
	}
	want := strconv.Itoa(os.Getuid()) + ":"
	if r := modeRecord(root, "/rw"); !strings.Contains(r.Value, " "+want) {
		t.Errorf("/rw owner = %+v, want uid %s", r, want)
	}
	if r := modeRecord(root, "/nonexistent"); r.OK || r.Detail == "" {
		t.Errorf("missing = %+v", r)
	}
}

func TestReadAndCgroupRecords(t *testing.T) {
	root := tree(t)
	if r := readRecord(root, "/rw/file"); !r.OK || r.Value != "1 bytes" {
		t.Errorf("read = %+v", r)
	}
	if r := readRecord(root, "/nonexistent"); r.OK {
		t.Errorf("read of a missing file = %+v", r)
	}
	if err := os.WriteFile(filepath.Join(root, "rw", "pids.max"), []byte("256\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := cgroupRecord(filepath.Join(root, "rw"), "pids.max"); !r.OK || r.Value != "256" {
		t.Errorf("cgroup = %+v", r)
	}
	if r := cgroupRecord(root, "memory.max"); r.OK {
		t.Errorf("missing cgroup file = %+v", r)
	}
}

func certPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "probe test CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestCertRecords(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.crt")
	data := append(certPEM(t), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})...)
	if err := os.WriteFile(good, data, 0o644); err != nil {
		t.Fatal(err)
	}
	recs := certRecords(good)
	if recs[0].Check != "certs" || !recs[0].OK || recs[0].Value != "1" {
		t.Errorf("certs = %+v", recs[0])
	}
	// The system pool of the test machine is not this single certificate.
	if len(recs) != 2 || recs[1].Check != "certpool" || recs[1].OK {
		t.Errorf("certpool = %+v", recs)
	}

	bad := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(bad, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := certRecords(bad)[0]; r.OK || !strings.HasPrefix(r.Detail, "1 ") {
		t.Errorf("unparsable certificate = %+v", r)
	}
	if r := certRecords(filepath.Join(dir, "nonexistent")); len(r) != 1 || r[0].OK {
		t.Errorf("missing file = %+v", r)
	}
}

func TestResolveRecord(t *testing.T) {
	if r := resolveRecord("localhost", 5*time.Second); !r.OK || r.Value == "" {
		t.Errorf("localhost = %+v", r)
	}
	if r := resolveRecord("probe.invalid", 5*time.Second); r.OK || r.Detail == "" {
		t.Errorf("probe.invalid = %+v", r)
	}
}

// On Linux the probe must really try each call: a record that says "not tested" would pass for
// a refusal in the containers step.
func TestMqueueRecord(t *testing.T) {
	if r := mqueueRecord(nil); r.Check != "mqueue" || r.OK || !strings.HasPrefix(r.Detail, notTested) {
		t.Errorf("without the check of Linux: %+v", r)
	}
	r := mqueueRecord(linuxIPC.mqueue)
	if r.Check != "mqueue" {
		t.Fatalf("mqueueRecord = %+v", r)
	}
	if tested := !strings.HasPrefix(r.Detail, notTested); tested != (runtime.GOOS == "linux") {
		t.Errorf("message queues tested on %s = %v: %+v", runtime.GOOS, tested, r)
	}
	if !r.OK && r.Detail == "" {
		t.Errorf("failure without detail: %+v", r)
	}
}

func TestSysvRecords(t *testing.T) {
	if recs := sysvRecords(nil); len(recs) != 1 || recs[0].Check != "sysv" || recs[0].OK || !strings.HasPrefix(recs[0].Detail, notTested) {
		t.Errorf("without the checks of Linux: %+v", recs)
	}
	recs := sysvRecords(linuxIPC.sysv)
	if runtime.GOOS != "linux" {
		if len(recs) != 1 || recs[0].OK {
			t.Errorf("System V IPC tested outside Linux: %+v", recs)
		}
		return
	}
	if len(recs) != 3 {
		t.Fatalf("sysvRecords = %+v, want shmget, msgget and semget", recs)
	}
	for _, r := range recs {
		if r.OK && r.Detail != "created" {
			t.Errorf("%s was created but not removed: %+v", r.Path, r)
		}
		if !r.OK && r.Detail == "" {
			t.Errorf("%s failed without detail", r.Path)
		}
	}
}

func TestScanEnv(t *testing.T) {
	root := tree(t)
	e := env{root: root, proc: filepath.Join(root, "proc"), cgroup: filepath.Join(root, "cgroup"),
		ca: filepath.Join(root, "ca.crt"), self: script(t, "exit 0"), timeout: 5 * time.Second}
	recs := scan(e, nil)
	if r := find(t, recs, "certs", e.ca); r.OK {
		t.Errorf("missing CA file = %+v", r)
	}
	if r := find(t, recs, "write", "/rw"); !r.OK {
		t.Errorf("/rw = %+v", r)
	}
	if r := find(t, recs, "exec", "/"); !r.OK {
		t.Errorf("exec in / = %+v", r)
	}
}

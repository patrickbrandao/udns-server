// Command probe reports, from inside a container, what the process can see and do: its
// identity, capabilities, mounts and resource limits (/proc/<pid>/limits), the files of /etc, the CA certificates, name
// resolution, the cgroup limits, and where it can write and execute files. It is a test
// program of the containers step of `make check-full` (test/containers), never part of the
// product, and it changes nothing it finds: every file it creates is removed at once, and
// existing files are only opened for writing, never written.
//
// Usage:
//
//	probe scan [name...]   everything above, for this process; resolves each name
//	probe proc <pid>       identity, capabilities, mounts, limits and command line of <pid>,
//	                       read from /proc/<pid> (in a container started with --pid)
//	probe noop             exits 0; used to test whether a copy of the probe can run
//
// Each line of the output is a JSON object (a record); the caller decides what is
// expected. The exit code is 0 when the probe ran, whatever it found, and 2 on a usage
// error.
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// record is one finding. OK means that the read, write, execution or resolution
// succeeded; it does not say whether that is expected.
type record struct {
	Check  string `json:"check"`
	Path   string `json:"path,omitempty"`
	OK     bool   `json:"ok"`
	Value  string `json:"value,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Files and folders read by the scan.
const (
	caFile     = "/etc/ssl/certs/ca-certificates.crt"
	cgroupRoot = "/sys/fs/cgroup"
	// maxEntries bounds the walk of the file system; reaching it is reported.
	maxEntries = 50000
)

// statusFields are the lines of /proc/<pid>/status that the scan reports.
var statusFields = []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb", "NoNewPrivs", "Seccomp"}

// modePaths are the paths whose mode and owner the scan reports.
var modePaths = []string{"/", "/etc", "/etc/ssl", "/etc/ssl/certs", caFile, "/usr/local/bin/udns-server", "/data"}

// readPaths are the files that the scan reads.
var readPaths = []string{caFile, "/etc/resolv.conf", "/etc/hosts", "/etc/hostname"}

// cgroupFiles are the cgroup v2 files of the limits of the container.
var cgroupFiles = []string{"cpu.max", "memory.max", "memory.swap.max", "pids.max"}

// skipWalk are the pseudo file systems that the write test does not walk.
var skipWalk = []string{"/proc", "/sys"}

func main() {
	os.Exit(run(defaultEnv(), os.Args[1:], os.Stdout, os.Stderr))
}

// env holds what the scan depends on, so that tests can point it at a scratch tree.
type env struct {
	root    string // file system root, "/" in a container
	proc    string // procfs, "/proc"
	cgroup  string // cgroup v2 root
	ca      string // CA certificates file
	self    string // the program copied to test execution
	timeout time.Duration
}

func defaultEnv() env {
	self, err := os.Executable()
	if err != nil {
		self = ""
	}
	return env{root: "/", proc: "/proc", cgroup: cgroupRoot, ca: caFile, self: self, timeout: 10 * time.Second}
}

func run(e env, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, "usage: probe scan [name...] | probe proc <pid> | probe http <method> <url> ... | probe noop")
		return 2
	}
	var recs []record
	switch args[0] {
	case "noop":
		return 0
	case "scan":
		// The scan tries to create and run files in every folder it can reach: never on
		// the file system of a machine, only in a container (Docker creates /.dockerenv).
		if e.root == "/" {
			if _, err := os.Stat("/.dockerenv"); err != nil {
				_, _ = fmt.Fprintln(stderr, "probe scan: refusing to run outside a Docker container (/.dockerenv not found)")
				return 2
			}
		}
		recs = scan(e, args[1:])
	case "proc":
		if len(args) != 2 {
			_, _ = fmt.Fprintln(stderr, "usage: probe proc <pid>")
			return 2
		}
		if _, err := strconv.Atoi(args[1]); err != nil {
			_, _ = fmt.Fprintf(stderr, "probe proc: invalid pid %q\n", args[1])
			return 2
		}
		recs = procRecords(filepath.Join(e.proc, args[1]))
	case "http":
		return runHTTP(e.timeout, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "probe: unknown command %q\n", args[0])
		return 2
	}
	if err := writeRecords(stdout, recs); err != nil {
		_, _ = fmt.Fprintf(stderr, "probe: %v\n", err)
		return 1
	}
	return 0
}

func writeRecords(w io.Writer, recs []record) error {
	enc := json.NewEncoder(w)
	for _, r := range recs {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

// scan collects every record of `probe scan`.
func scan(e env, names []string) []record {
	recs := []record{{
		Check: "identity",
		OK:    true,
		Value: fmt.Sprintf("uid=%d gid=%d groups=%s", os.Getuid(), os.Getgid(), groups()),
	}}
	recs = append(recs, procRecords(filepath.Join(e.proc, "self"))...)
	for _, p := range modePaths {
		recs = append(recs, modeRecord(e.root, p))
	}
	for _, p := range readPaths {
		recs = append(recs, readRecord(e.root, p))
	}
	recs = append(recs, certRecords(e.ca)...)
	for _, n := range names {
		recs = append(recs, resolveRecord(n, e.timeout))
	}
	for _, f := range cgroupFiles {
		recs = append(recs, cgroupRecord(e.cgroup, f))
	}
	recs = append(recs, mqueueRecord(linuxIPC.mqueue))
	recs = append(recs, sysvRecords(linuxIPC.sysv)...)

	mounts := readMounts(filepath.Join(e.proc, "self", "mountinfo"))
	writes := walkWrites(e.root, skipWalk, maxEntries)
	recs = append(recs, writes...)
	recs = append(recs, execRecords(e, writes, mounts)...)
	return recs
}

func groups() string {
	gs, err := os.Getgroups()
	if err != nil {
		return "unknown"
	}
	s := make([]string, len(gs))
	for i, g := range gs {
		s[i] = strconv.Itoa(g)
	}
	return strings.Join(s, ",")
}

// --- /proc --------------------------------------------------------------------------------

// procRecords reports the status fields, every mount, the limits of open files and processes
// and the command line of the process whose /proc folder is dir.
func procRecords(dir string) []record {
	var recs []record
	f, err := os.Open(filepath.Join(dir, "status")) //nolint:gosec // G304: a /proc path built by the probe
	if err != nil {
		recs = append(recs, record{Check: "status", Path: dir, Detail: err.Error()})
	} else {
		fields := parseStatus(f)
		_ = f.Close()
		for _, k := range statusFields {
			v, ok := fields[k]
			recs = append(recs, record{Check: "status", Path: k, OK: ok, Value: v})
		}
	}
	mounts := readMounts(filepath.Join(dir, "mountinfo"))
	if mounts == nil {
		recs = append(recs, record{Check: "mount", Path: dir, Detail: "mountinfo not readable"})
	}
	for _, m := range mounts {
		recs = append(recs, record{Check: "mount", Path: m.point, OK: true, Value: m.fstype,
			Detail: m.options + " " + m.super})
	}
	recs = append(recs, limitRecords(filepath.Join(dir, "limits"))...)
	cmd, err := os.ReadFile(filepath.Join(dir, "cmdline")) //nolint:gosec // G304: a /proc path built by the probe
	if err != nil {
		recs = append(recs, record{Check: "cmdline", Path: dir, Detail: err.Error()})
	} else {
		recs = append(recs, record{Check: "cmdline", Path: dir, OK: true,
			Value: strings.TrimSpace(strings.ReplaceAll(string(cmd), "\x00", " "))})
	}
	return recs
}

// parseStatus reads the "Name:\tvalue" lines of /proc/<pid>/status. Values with several
// fields, such as Uid, are joined with single spaces.
func parseStatus(r io.Reader) map[string]string {
	fields := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fields[k] = strings.Join(strings.Fields(v), " ")
	}
	return fields
}

// limitNames are the lines of /proc/<pid>/limits that the probe reports, by record path.
var limitNames = map[string]string{"nofile": "Max open files", "nproc": "Max processes"}

// limitRecords reports the soft and hard limits of open files (nofile) and processes (nproc)
// of /proc/<pid>/limits, as "<soft> <hard>".
func limitRecords(path string) []record {
	f, err := os.Open(path) //nolint:gosec // G304: a /proc path built by the probe
	if err != nil {
		return []record{{Check: "limit", Path: "nofile", Detail: err.Error()}, {Check: "limit", Path: "nproc", Detail: err.Error()}}
	}
	defer func() { _ = f.Close() }()
	values := parseLimits(f)
	recs := make([]record, 0, len(limitNames))
	for _, k := range []string{"nofile", "nproc"} {
		v, ok := values[limitNames[k]]
		r := record{Check: "limit", Path: k, OK: ok, Value: v}
		if !ok {
			r.Detail = "no line " + limitNames[k] + " in " + path
		}
		recs = append(recs, r)
	}
	return recs
}

// parseLimits reads the format of /proc/<pid>/limits: a header, then one line per limit
// with its name, the soft and hard values and, for some, the unit. It returns "<soft> <hard>"
// by name.
func parseLimits(r io.Reader) map[string]string {
	values := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		for _, name := range limitNames {
			rest, ok := strings.CutPrefix(sc.Text(), name+" ")
			if !ok {
				continue
			}
			if f := strings.Fields(rest); len(f) >= 2 {
				values[name] = f[0] + " " + f[1]
			}
		}
	}
	return values
}

// mount is one line of /proc/<pid>/mountinfo.
type mount struct {
	point   string // mount point
	options string // per-mount options, such as ro or rw,noexec
	fstype  string
	super   string // options of the file system
}

func readMounts(path string) []mount {
	f, err := os.Open(path) //nolint:gosec // G304: a /proc path built by the probe
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()
	return parseMountinfo(f)
}

// parseMountinfo reads the format of proc(5): fields 5 and 6 are the mount point and the
// per-mount options; after the separator "-" come the type, the source and the options
// of the file system.
func parseMountinfo(r io.Reader) []mount {
	mounts := []mount{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		sep := -1
		for i, s := range f {
			if s == "-" && i >= 6 {
				sep = i
				break
			}
		}
		if sep < 0 || len(f) < sep+3 {
			continue
		}
		m := mount{point: unescapeMount(f[4]), options: f[5], fstype: f[sep+1]}
		if len(f) > sep+3 {
			m.super = f[sep+3]
		}
		mounts = append(mounts, m)
	}
	return mounts
}

// unescapeMount decodes the octal escapes (\040 for a space) of a mount point.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// --- Files of /etc and name resolution -------------------------------------------------------

// modeRecord reports the mode, the owner and the kind of root+p, without following a
// final symbolic link.
func modeRecord(root, p string) record {
	info, err := os.Lstat(filepath.Join(root, p))
	if err != nil {
		return record{Check: "mode", Path: p, Detail: err.Error()}
	}
	uid, gid := owner(info)
	kind := "file"
	switch {
	case info.IsDir():
		kind = "dir"
	case info.Mode()&fs.ModeSymlink != 0:
		kind = "symlink"
	}
	return record{Check: "mode", Path: p, OK: true,
		Value: fmt.Sprintf("%04o %d:%d %s", info.Mode().Perm(), uid, gid, kind)}
}

func readRecord(root, p string) record {
	b, err := os.ReadFile(filepath.Join(root, p)) //nolint:gosec // G304: fixed paths of the probe
	if err != nil {
		return record{Check: "read", Path: p, Detail: err.Error()}
	}
	return record{Check: "read", Path: p, OK: true, Value: strconv.Itoa(len(b)) + " bytes"}
}

// certRecords counts the certificates of the CA file and compares them with the pool
// that Go loads for TLS (x509.SystemCertPool), which must hold exactly them.
func certRecords(path string) []record {
	b, err := os.ReadFile(path) //nolint:gosec // G304: the CA file of the probe environment
	if err != nil {
		return []record{{Check: "certs", Path: path, Detail: err.Error()}}
	}
	pool := x509.NewCertPool()
	n, bad := 0, 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			bad++
			continue
		}
		pool.AddCert(c)
		n++
	}
	recs := []record{{Check: "certs", Path: path, OK: n > 0 && bad == 0, Value: strconv.Itoa(n),
		Detail: fmt.Sprintf("%d certificates could not be parsed", bad)}}
	sys, err := x509.SystemCertPool()
	switch {
	case err != nil:
		recs = append(recs, record{Check: "certpool", Path: path, Detail: err.Error()})
	case !sys.Equal(pool):
		recs = append(recs, record{Check: "certpool", Path: path,
			Detail: "x509.SystemCertPool differs from the certificates of the file"})
	default:
		recs = append(recs, record{Check: "certpool", Path: path, OK: true,
			Value: "x509.SystemCertPool holds the certificates of the file"})
	}
	return recs
}

func resolveRecord(name string, timeout time.Duration) record {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(ctx, name)
	if err != nil {
		return record{Check: "resolve", Path: name, Detail: err.Error()}
	}
	sort.Strings(addrs)
	return record{Check: "resolve", Path: name, OK: len(addrs) > 0, Value: strings.Join(addrs, " ")}
}

func cgroupRecord(dir, name string) record {
	b, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: fixed cgroup files
	if err != nil {
		return record{Check: "cgroup", Path: name, Detail: err.Error()}
	}
	return record{Check: "cgroup", Path: name, OK: true, Value: strings.TrimSpace(string(b))}
}

// --- Writing and execution ---------------------------------------------------------------

// probeName is the name of the files that the write and execution tests create.
func probeName(kind string) string {
	return fmt.Sprintf(".udns-probe-%s-%d", kind, os.Getpid())
}

// walkWrites walks root, except the folders of skip, and tries to create a file in every
// folder and to open every regular file for writing. Symbolic links, devices, sockets and
// pipes are left alone. At most limit entries are tried; reaching the limit is reported.
func walkWrites(root string, skip []string, limit int) []record {
	// WalkDir gives clean paths below the root, whose name would not be their prefix otherwise.
	root = filepath.Clean(root)
	var recs []record
	n := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		rel := "/" + strings.TrimPrefix(strings.TrimPrefix(p, root), "/")
		if err != nil {
			recs = append(recs, record{Check: "list", Path: rel, Detail: err.Error()})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		for _, s := range skip {
			if rel == s {
				return fs.SkipDir
			}
		}
		if n >= limit {
			recs = append(recs, record{Check: "walk", Path: root,
				Detail: fmt.Sprintf("stopped after %d entries", limit)})
			return fs.SkipAll
		}
		n++
		switch {
		case d.IsDir():
			recs = append(recs, tryCreate(p, rel))
		case d.Type().IsRegular():
			recs = append(recs, tryOpenWrite(p, rel))
		}
		return nil
	})
	if err != nil {
		recs = append(recs, record{Check: "walk", Path: root, Detail: err.Error()})
	}
	return recs
}

// tryCreate creates a new file in dir and removes it at once.
func tryCreate(dir, rel string) record {
	name := filepath.Join(dir, probeName("write"))
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: a new file the probe removes at once
	if err != nil {
		return record{Check: "write", Path: rel, Detail: err.Error()}
	}
	_ = f.Close()
	if err := os.Remove(name); err != nil {
		return record{Check: "write", Path: rel, OK: true, Detail: "created; could not remove " + name + ": " + err.Error()}
	}
	return record{Check: "write", Path: rel, OK: true, Detail: "created a file"}
}

// tryOpenWrite opens an existing file for appending and closes it without writing.
func tryOpenWrite(p, rel string) record {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0) //nolint:gosec // G304: opened, never written
	if err != nil {
		return record{Check: "write", Path: rel, Detail: err.Error()}
	}
	_ = f.Close()
	return record{Check: "write", Path: rel, OK: true, Detail: "opened for writing (nothing written)"}
}

// execRecords tries to run a copy of the probe in each writable folder that is a mount
// point or whose parent is not writable: the places where a written file could be run.
func execRecords(e env, writes []record, mounts []mount) []record {
	writable := map[string]bool{}
	for _, r := range writes {
		if r.Check == "write" && r.OK {
			writable[r.Path] = true
		}
	}
	points := map[string]bool{}
	for _, m := range mounts {
		points[m.point] = true
	}
	var dirs []string
	for _, r := range writes {
		if r.Check != "write" || !r.OK {
			continue
		}
		info, err := os.Lstat(filepath.Join(e.root, r.Path))
		if err != nil || !info.IsDir() {
			continue
		}
		if r.Path == "/" || points[r.Path] || !writable[filepath.Dir(r.Path)] {
			dirs = append(dirs, r.Path)
		}
	}
	recs := make([]record, 0, len(dirs))
	for _, d := range dirs {
		recs = append(recs, tryExec(filepath.Join(e.root, d), d, e.self, e.timeout))
	}
	return recs
}

// tryExec copies src into dir, runs the copy with the argument "noop" and removes it.
func tryExec(dir, rel, src string, timeout time.Duration) record {
	if src == "" {
		return record{Check: "exec", Path: rel, Detail: "the path of the probe is unknown"}
	}
	dst := filepath.Join(dir, probeName("exec"))
	if err := copyFile(src, dst); err != nil {
		return record{Check: "exec", Path: rel, Detail: "copy: " + err.Error()}
	}
	defer func() { _ = os.Remove(dst) }()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, dst, "noop").CombinedOutput() //nolint:gosec // G204: runs the copy of the probe itself
	if err != nil {
		detail := err.Error()
		if errors.Is(err, fs.ErrPermission) {
			detail = "denied: " + detail
		}
		if len(out) > 0 {
			detail += ": " + strings.TrimSpace(string(out))
		}
		return record{Check: "exec", Path: rel, Detail: detail}
	}
	return record{Check: "exec", Path: rel, OK: true, Detail: "ran a copy of the probe"}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // G304: the probe binary
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700) //nolint:gosec // G302,G304: an executable copy, removed after the test
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

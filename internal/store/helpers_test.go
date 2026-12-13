package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql/driver"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// The test binary runs again as another process, which does what childEnv names with the
// data folder that is its working folder. Only a real process can be killed, or be refused
// by a lock.
const (
	childEnv     = "STORE_TEST_CHILD"
	childKillEnv = "STORE_TEST_KILL_AT"
)

// killAt is the call of the SQL function test_point that kills the process; 0 never does.
var killAt, points int64

// cancelStatement is what the SQL function test_cancel calls, in the middle of a statement.
var cancelStatement func()

func TestMain(m *testing.M) {
	// test_point() marks a place between two statements of a migration.
	sqlite.MustRegisterScalarFunction("test_point", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		if points++; points == killAt {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			// The signal is on its way, maybe slowly. Without a timer, Go could find every
			// goroutine blocked and end the process first, with "all goroutines are asleep".
			for {
				time.Sleep(time.Second)
			}
		}
		return points, nil
	})
	sqlite.MustRegisterScalarFunction("test_cancel", 0, func(*sqlite.FunctionContext, []driver.Value) (driver.Value, error) {
		cancelStatement()
		return int64(0), nil
	})
	if action := os.Getenv(childEnv); action != "" {
		var err error
		if killAt, err = strconv.ParseInt(os.Getenv(childKillEnv), 10, 64); err == nil {
			err = children[action]()
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// children are the actions of the other process.
var children = map[string]func() error{
	// hold opens the store, says so, and keeps it open until it is killed.
	"hold": func() error {
		if _, err := Open(context.Background(), "."); err != nil {
			return err
		}
		fmt.Println("open")
		time.Sleep(time.Hour)
		return nil
	},
	// migrate opens the store with all the test migrations and dies at the point killAt.
	"migrate": func() error {
		s, err := open(context.Background(), ".", testMigrations(3))
		if err != nil {
			return err
		}
		return s.Close()
	},
	// limited writes until the limit of file size of the process stops it.
	"limited": limitedChild,
	"explain": explainChild,
	"unknown": unknownChild,
}

// childCommand returns the command that runs this test binary, and nothing else, as another
// process. It is killed when the test ends, if it is still running.
func childCommand(t *testing.T, action, dir string, killPoint int) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), exe) //nolint:gosec // G204: runs the test binary itself, without arguments
	cmd.Dir = dir
	// With -race, a process waits one second before it ends, unless told otherwise.
	cmd.Env = append(os.Environ(), "GORACE=atexit_sleep_ms=0",
		childEnv+"="+action, childKillEnv+"="+strconv.Itoa(killPoint))
	t.Cleanup(func() {
		if cmd.Process != nil && cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})
	return cmd
}

// testMigrations returns the first n of three migrations: the one of the program, one that
// creates a table with data, and one that rebuilds it, with points where a test may kill
// the process between the statements. The last one, applied twice, would leave other data.
func testMigrations(n int) []migration {
	program, err := loadMigrations(migrationFiles)
	if err != nil {
		panic(err)
	}
	return append(program[:1:1], []migration{
		{version: 2, name: "items", sql: `
			SELECT test_point();
			CREATE TABLE item (id INTEGER PRIMARY KEY, value TEXT NOT NULL) STRICT;
			SELECT test_point();
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2000)
				INSERT INTO item SELECT i, 'value ' || i FROM n;
			SELECT test_point();`},
		{version: 3, name: "rebuild", sql: `
			SELECT test_point();
			CREATE TABLE item2 (id INTEGER PRIMARY KEY, value TEXT NOT NULL, size INTEGER NOT NULL) STRICT;
			SELECT test_point();
			INSERT INTO item2 SELECT id, value || '!', length(value) FROM item;
			SELECT test_point();
			DROP TABLE item;
			SELECT test_point();
			ALTER TABLE item2 RENAME TO item;
			SELECT test_point();`},
	}[:n-1]...)
}

func openTest(t *testing.T, dir string, version int) *Store {
	t.Helper()
	s, err := open(t.Context(), dir, testMigrations(version))
	if err != nil {
		t.Fatalf("open with schema %d: %v", version, err)
	}
	t.Cleanup(func() { closeTest(t, s) })
	return s
}

func closeTest(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

// queryInt runs a query of one number.
func queryInt(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	err := s.view(t.Context(), func(tx *txn) error {
		_, err := tx.get(query, args, &n)
		return err
	})
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func mustExec(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	err := s.update(t.Context(), func(tx *txn) error {
		_, err := tx.exec(query, args...)
		return err
	})
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

// sequence draws numbers that repeat with the same seed, which the tests print.
type sequence struct {
	seed uint64
	n    int
}

// seedEnv gives the tests the seed that a failed one printed, to have the same numbers again.
const seedEnv = "STORE_TEST_SEED"

func newSeed(t *testing.T) uint64 {
	t.Helper()
	seed := binary.BigEndian.Uint64(randomBytes(8))
	if text := os.Getenv(seedEnv); text != "" {
		var err error
		if seed, err = strconv.ParseUint(text, 10, 64); err != nil {
			t.Fatalf("%s: %v", seedEnv, err)
		}
	}
	t.Logf("seed %d; to repeat: %s=%[1]d", seed, seedEnv)
	return seed
}

// below returns a number from 0 to limit-1.
func (s *sequence) below(limit int) int {
	s.n++
	sum := sha256.Sum256(fmt.Append(nil, s.seed, " ", s.n))
	return int(binary.BigEndian.Uint32(sum[:])) * limit >> 32
}

func (s *sequence) shuffle(batches []Batch) {
	for i := range batches {
		j := i + s.below(len(batches)-i)
		batches[i], batches[j] = batches[j], batches[i]
	}
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// copyFiles copies the files of one folder to a new one.
func copyFiles(t *testing.T, from string, except ...string) string {
	t.Helper()
	to := t.TempDir()
	entries, err := os.ReadDir(from)
	if err != nil {
		t.Fatal(err)
	}
next:
	for _, e := range entries {
		for _, name := range except {
			if e.Name() == name {
				continue next
			}
		}
		writeFile(t, filepath.Join(to, e.Name()), readFile(t, filepath.Join(from, e.Name())))
	}
	return to
}

// folderText has the name, the mode and the content of each file of a folder.
func folderText(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&out, "%s %v %x\n", e.Name(), e.Type(), sha256.Sum256(readFile(t, filepath.Join(dir, e.Name()))))
	}
	return out.String()
}

// findBytes returns the files of dir that hold the secret, as it is or in a usual encoding.
func findBytes(t *testing.T, dir string, secret []byte) []string {
	t.Helper()
	forms := [][]byte{
		secret,
		[]byte(hex.EncodeToString(secret)),
		[]byte(strings.ToUpper(hex.EncodeToString(secret))),
		[]byte(strings.TrimRight(base64.StdEncoding.EncodeToString(secret), "=")),
		[]byte(base64.RawURLEncoding.EncodeToString(secret)),
	}
	var found []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		content := readFile(t, path)
		for _, form := range forms {
			if bytes.Contains(content, form) {
				found = append(found, d.Name())
				break
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

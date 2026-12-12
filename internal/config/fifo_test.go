//go:build linux || darwin

package config

import (
	"path/filepath"
	"syscall"
	"testing"
)

// mkfifo creates a named pipe. Opening it for reading blocks until a writer opens
// it, which never happens here.
func mkfifo(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestNamedPipesAreRefusedWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := mkfifo(t, dir, "fifo")
	cfg := writeFile(t, dir, "config.yaml", "", 0o600)

	t.Run("--config", func(t *testing.T) {
		err := loadWithoutOpening(t, env{}.options(fifo))
		wantProblem(t, err, fifo, "", "the configuration file is not a regular file: it is a named pipe (FIFO)")
	})
	t.Run("UDNS_CONFIG", func(t *testing.T) {
		err := loadWithoutOpening(t, env{"UDNS_CONFIG": fifo}.options(""))
		wantProblem(t, err, fifo, "", "it is a named pipe (FIFO)")
	})
	t.Run("_FILE variable", func(t *testing.T) {
		err := loadWithoutOpening(t, env{"UDNS_SYNC_GROUP_SECRET_FILE": fifo}.options(cfg))
		wantProblem(t, err, "UDNS_SYNC_GROUP_SECRET_FILE", "sync.group_secret",
			"the secret file named by UDNS_SYNC_GROUP_SECRET_FILE is not a regular file: it is a named pipe (FIFO)")
	})
	t.Run("_file key", func(t *testing.T) {
		withFile := writeFile(t, dir, "secret.yaml", "sync:\n  group_secret_file: fifo\n", 0o600)
		err := loadWithoutOpening(t, env{}.options(withFile))
		wantProblem(t, err, "secret.yaml:2:3", "sync.group_secret",
			"the secret file named by sync.group_secret_file is not a regular file: it is a named pipe (FIFO)")
	})
}

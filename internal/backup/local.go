package backup

import (
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	// BackupsDirName is the directory inside data_dir where local backups are stored (specs/015).
	BackupsDirName = "backups"

	// DefaultLocalKeep is the default number of local backup copies retained (specs/004, specs/015).
	DefaultLocalKeep = 7

	backupFilePrefix = "udns-backup-"
	backupFileExt    = ".udnsbak"
	backupTimeLayout = "20060102T150405.000Z"

	backupDirPerm  = 0o700
	backupFilePerm = 0o600
)

// BackupEntry describes one local or remote backup file.
type BackupEntry struct {
	Name        string    `json:"name"`
	Path        string    `json:"path,omitempty"`
	Key         string    `json:"key,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
	SizeBytes   int64     `json:"size_bytes"`
	Destination string    `json:"destination"`
	ServerName  string    `json:"server_name,omitempty"`
}

// sanitizeServerName makes a server name safe for use in backup filenames and S3 object paths.
func sanitizeServerName(name string) string {
	var b strings.Builder
	for i := range len(name) {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' {
			b.WriteByte(c)
		} else {
			b.WriteByte('_')
		}
		if b.Len() >= 64 {
			break
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "server"
	}
	return out
}

// formatBackupFilename creates a lexicographically sortable backup filename with UTC timestamp and server name.
func formatBackupFilename(ts time.Time, serverName string) string {
	return backupFilePrefix + ts.UTC().Format(backupTimeLayout) + "-" + sanitizeServerName(serverName) + backupFileExt
}

// parseBackupFilenameTime extracts the UTC timestamp from a backup filename produced by formatBackupFilename.
func parseBackupFilenameTime(name string) (time.Time, bool) {
	if !strings.HasPrefix(name, backupFilePrefix) || !strings.HasSuffix(name, backupFileExt) {
		return time.Time{}, false
	}
	rest := strings.TrimPrefix(name, backupFilePrefix)
	if len(rest) < len(backupTimeLayout) {
		return time.Time{}, false
	}
	ts, err := time.Parse(backupTimeLayout, rest[:len(backupTimeLayout)])
	if err != nil {
		return time.Time{}, false
	}
	return ts.UTC(), true
}

// localBackupsDir returns <data_dir>/backups.
func localBackupsDir(dataDir string) string {
	return filepath.Join(dataDir, BackupsDirName)
}

// ensureBackupsDir creates <data_dir>/backups with 0700 permissions and rejects symlinks.
func ensureBackupsDir(dataDir string) (string, error) {
	if dataDir == "" {
		return "", errors.New("backup: data_dir is empty")
	}
	dir := localBackupsDir(dataDir)
	info, err := os.Lstat(dir)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("backup: stat backups directory: %w", err)
		}
		if err := os.MkdirAll(dir, backupDirPerm); err != nil {
			return "", fmt.Errorf("backup: create backups directory: %w", err)
		}
		if err := os.Chmod(dir, backupDirPerm); err != nil { //nolint:gosec // G302: backups dir requires 0700 for owner traversal
			return "", fmt.Errorf("backup: chmod backups directory: %w", err)
		}
		info, err = os.Lstat(dir)
		if err != nil {
			return "", fmt.Errorf("backup: stat backups directory: %w", err)
		}
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("backup: backups directory: %w", ErrSymlink)
	}
	if !info.IsDir() {
		return "", errors.New("backup: backups path is not a directory")
	}
	if info.Mode().Perm() != backupDirPerm {
		if err := os.Chmod(dir, backupDirPerm); err != nil { //nolint:gosec // G302: backups dir requires 0700 for owner traversal
			return "", fmt.Errorf("backup: chmod backups directory: %w", err)
		}
	}
	return dir, nil
}

// WriteLocal atomically writes an encrypted backup payload into <data_dir>/backups/ with
// 0600 permissions, O_EXCL|O_NOFOLLOW, file fsync, rename, and directory fsync.
func WriteLocal(dataDir string, filename string, data []byte) (string, error) {
	if filename == "" || strings.Contains(filename, "/") || strings.Contains(filename, "\\") || filename == "." || filename == ".." {
		return "", fmt.Errorf("%w: invalid backup filename", ErrInvalidFormat)
	}
	dir, err := ensureBackupsDir(dataDir)
	if err != nil {
		return "", err
	}

	target := filepath.Join(dir, filename)
	if info, err := os.Lstat(target); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("backup: write %s: %w", filename, ErrSymlink)
		}
		// Never overwrite an existing backup: disambiguate with a random suffix.
		var rnd [4]byte
		if _, rerr := rand.Read(rnd[:]); rerr != nil {
			return "", fmt.Errorf("backup: generate collision suffix: %w", rerr)
		}
		base := strings.TrimSuffix(filename, backupFileExt)
		filename = base + "-" + hex.EncodeToString(rnd[:]) + backupFileExt
		target = filepath.Join(dir, filename)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("backup: stat %s: %w", filename, err)
	}

	var tmpRnd [8]byte
	if _, err := rand.Read(tmpRnd[:]); err != nil {
		return "", fmt.Errorf("backup: random temp name: %w", err)
	}
	tmpPath := filepath.Join(dir, "."+filename+".tmp."+hex.EncodeToString(tmpRnd[:]))

	//nolint:gosec // G304: tmpPath is inside the validated backups directory with O_EXCL|O_NOFOLLOW
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, backupFilePerm)
	if err != nil {
		return "", fmt.Errorf("backup: create temp file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(backupFilePerm); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("backup: chmod temp file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("backup: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("backup: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("backup: close temp file: %w", err)
	}

	if info, err := os.Lstat(target); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("backup: write %s: %w", filename, ErrSymlink)
	}
	if err := os.Rename(tmpPath, target); err != nil {
		return "", fmt.Errorf("backup: rename %s: %w", filename, err)
	}
	cleanup = false

	// Fsync directory so the rename is durable.
	if df, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err == nil { //nolint:gosec // G304: dir is validated backups dir
		_ = df.Sync()
		_ = df.Close()
	}
	return target, nil
}

// ListLocal lists local backup copies in <data_dir>/backups/ sorted newest-first.
// Symlinks, subdirectories, and temporary files are ignored.
func ListLocal(dataDir string) ([]BackupEntry, error) {
	if dataDir == "" {
		return nil, errors.New("backup: data_dir is empty")
	}
	dir := localBackupsDir(dataDir)
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("backup: stat backups directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("backup: backups directory: %w", ErrSymlink)
	}
	if !info.IsDir() {
		return nil, errors.New("backup: backups path is not a directory")
	}

	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("backup: read backups directory: %w", err)
	}
	var out []BackupEntry
	for _, de := range dirEntries {
		name := de.Name()
		if strings.HasPrefix(name, ".") || !strings.HasSuffix(name, backupFileExt) {
			continue
		}
		fullPath := filepath.Join(dir, name)
		fi, err := os.Lstat(fullPath)
		if err != nil {
			continue
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		entry := BackupEntry{
			Name:        name,
			Path:        fullPath,
			SizeBytes:   fi.Size(),
			Destination: "local",
		}
		if hdr, herr := readBackupHeader(fullPath); herr == nil {
			entry.Timestamp = hdr.CreatedAt
			entry.ServerName = hdr.ServerName
		} else if ts, ok := parseBackupFilenameTime(name); ok {
			entry.Timestamp = ts
		} else {
			entry.Timestamp = fi.ModTime().UTC()
		}
		out = append(out, entry)
	}
	sortEntriesNewestFirst(out)
	return out, nil
}

func sortEntriesNewestFirst(entries []BackupEntry) {
	slices.SortFunc(entries, func(a, b BackupEntry) int {
		if c := b.Timestamp.Compare(a.Timestamp); c != 0 {
			return c
		}
		return cmp.Compare(b.Name, a.Name)
	})
}

// RotateLocal removes older local backup copies in <data_dir>/backups/, keeping the
// keep newest copies (default DefaultLocalKeep when keep <= 0). It returns the number
// of deleted files.
func RotateLocal(dataDir string, keep int) (int, error) {
	if keep <= 0 {
		keep = DefaultLocalKeep
	}
	entries, err := ListLocal(dataDir)
	if err != nil {
		return 0, err
	}
	if len(entries) <= keep {
		return 0, nil
	}
	deleted := 0
	for _, e := range entries[keep:] {
		fi, err := os.Lstat(e.Path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return deleted, fmt.Errorf("backup: stat %s: %w", e.Name, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return deleted, fmt.Errorf("backup: remove %s: %w", e.Name, ErrSymlink)
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if err := os.Remove(e.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return deleted, fmt.Errorf("backup: remove %s: %w", e.Name, err)
		}
		deleted++
	}
	return deleted, nil
}

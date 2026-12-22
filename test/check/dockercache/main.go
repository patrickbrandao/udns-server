// Command dockercache keeps the Docker build cache records that demonstrably
// belong to udns-server within a size limit (P-06 / task 110).
//
// It inspects `docker buildx du --verbose`, selects only reclaimable records
// whose description carries an unmistakable udns-server marker regardless of
// record type (both exec.cachemount and regular), and prunes the oldest ones
// by explicit `id=<ID>` filter only when their combined size exceeds the limit.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultLimitMiB = 1536 // 1.5 GiB
	dockerTimeout   = 60 * time.Second
)

type cacheEntry struct {
	ID          string
	CreatedAt   time.Time
	Reclaimable bool
	SizeBytes   int64
	Description string
	Type        string
}

var projectMarkers = []string{
	"udns-server-npm",
	"udns-server-gocache",
	"udns-server-context-",
	".udns-server-image",
	"/cmd/udns-server",
	"/usr/local/bin/udns-server",
	"cmd/udns-server/licenses/",
}

type runner interface {
	du(builder string) (string, error)
	pruneID(builder, id string) error
}

type dockerRunner struct{}

func (dockerRunner) du(builder string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dockerTimeout)
	defer cancel()
	args := []string{"buildx", "du", "--verbose"}
	if builder != "" {
		args = append(args, "--builder", builder)
	}
	cmd := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed docker binary with controlled buildx flags
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("docker %s: %s", strings.Join(args, " "), msg)
	}
	return out.String(), nil
}

func (dockerRunner) pruneID(builder, id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), dockerTimeout)
	defer cancel()
	args := []string{"buildx", "prune", "--force", "--filter", "id=" + id}
	if builder != "" {
		args = append(args, "--builder", builder)
	}
	cmd := exec.CommandContext(ctx, "docker", args...) // #nosec G204 -- fixed docker binary with controlled buildx id filter
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errBuf.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("docker %s: %s", strings.Join(args, " "), msg)
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], dockerRunner{}, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "dockercache: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, r runner, logOut io.Writer) error {
	fs := flag.NewFlagSet("dockercache", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	limitMiB := fs.Int64("limit", defaultLimitMiB, "maximum size in MiB for udns-server Docker build cache records")
	builder := fs.String("builder", "", "optional docker buildx builder name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *limitMiB < 0 {
		return errors.New("limit must be non-negative")
	}

	raw, err := r.du(*builder)
	if err != nil {
		return err
	}
	entries := parseBuildxDU(raw)
	limitBytes := *limitMiB * 1024 * 1024
	toPrune, totalBytes := selectForPrune(entries, limitBytes)
	if len(toPrune) == 0 {
		return nil
	}

	var prunedBytes int64
	var prunedCount int
	for _, e := range toPrune {
		if err := r.pruneID(*builder, e.ID); err != nil {
			return err
		}
		prunedBytes += e.SizeBytes
		prunedCount++
	}
	_, _ = fmt.Fprintf(logOut, "dockercache: pruned %d udns-server build cache entries (%.1f MiB freed from %.1f MiB; limit %d MiB)\n",
		prunedCount, float64(prunedBytes)/(1024*1024), float64(totalBytes)/(1024*1024), *limitMiB)
	return nil
}

func isProjectEntry(e cacheEntry) bool {
	if e.ID == "" || !e.Reclaimable || e.SizeBytes <= 0 {
		return false
	}
	// Do not filter on e.Type: Docker alternates cache entries between
	// exec.cachemount and regular (for example after interrupted builds).
	for _, marker := range projectMarkers {
		if strings.Contains(e.Description, marker) {
			return true
		}
	}
	return false
}

func selectForPrune(entries []cacheEntry, limitBytes int64) ([]cacheEntry, int64) {
	var owned []cacheEntry
	var total int64
	for _, e := range entries {
		if !isProjectEntry(e) {
			continue
		}
		owned = append(owned, e)
		total += e.SizeBytes
	}
	if total <= limitBytes {
		return nil, total
	}

	sort.Slice(owned, func(i, j int) bool {
		if !owned[i].CreatedAt.Equal(owned[j].CreatedAt) {
			return owned[i].CreatedAt.Before(owned[j].CreatedAt)
		}
		return owned[i].ID < owned[j].ID
	})

	remaining := total
	var prune []cacheEntry
	for _, e := range owned {
		if remaining <= limitBytes {
			break
		}
		prune = append(prune, e)
		remaining -= e.SizeBytes
	}
	return prune, total
}

func parseBuildxDU(raw string) []cacheEntry {
	var entries []cacheEntry
	var cur cacheEntry
	inEntry := false

	flush := func() {
		if inEntry && cur.ID != "" {
			entries = append(entries, cur)
		}
		cur = cacheEntry{}
		inEntry = false
	}

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		switch key {
		case "ID":
			flush()
			cur.ID = val
			inEntry = true
		case "Created at":
			if t, err := parseCreatedAt(val); err == nil {
				cur.CreatedAt = t
			}
		case "Reclaimable":
			cur.Reclaimable = strings.EqualFold(val, "true")
		case "Size":
			if n, err := parseSize(val); err == nil {
				cur.SizeBytes = n
			}
		case "Description":
			cur.Description = val
		case "Type":
			cur.Type = val
		}
	}
	flush()
	return entries
}

func parseCreatedAt(s string) (time.Time, error) {
	layouts := []string{
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05 -0700 MST",
		time.RFC3339Nano,
		time.RFC3339,
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported timestamp %q", s)
}

func parseSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty size")
	}
	i := 0
	for i < len(s) && ((s[i] >= '0' && s[i] <= '9') || s[i] == '.') {
		i++
	}
	if i == 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	num, err := strconv.ParseFloat(s[:i], 64)
	if err != nil || num < 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	unit := strings.TrimSpace(s[i:])
	var mult float64
	switch unit {
	case "", "B":
		mult = 1
	case "kB":
		mult = 1e3
	case "MB":
		mult = 1e6
	case "GB":
		mult = 1e9
	case "TB":
		mult = 1e12
	case "KiB":
		mult = 1024
	case "MiB":
		mult = 1024 * 1024
	case "GiB":
		mult = 1024 * 1024 * 1024
	case "TiB":
		mult = 1024 * 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("unknown size unit %q", unit)
	}
	return int64(num * mult), nil
}

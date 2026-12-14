package main

import (
	"io/fs"
	"math"
	"path"
	"strconv"
	"strings"
)

// limitMemory tells Go how much memory there is, so that it cleans more often instead of going over the limit of the
// container, or of the systemd unit, which would end the process (docs/accounts.md, "Cost of a password"). GOMEMLIMIT,
// which Go reads by itself, comes first. It returns the limit in use, or zero without any.
//
// The limit is of five eighths of the one of the container: what is not of Go counts there too, such as the memory of
// SQLite and the files in cache, and the one of Go is not a hard one.
func (s *system) limitMemory() int64 {
	if v, ok := s.lookupEnv("GOMEMLIMIT"); !ok || v == "" {
		if limit := containerMemory(s.root); limit > 0 {
			s.setMemoryLimit(limit / 8 * 5)
		}
	}
	if limit := s.setMemoryLimit(-1); limit != math.MaxInt64 { // -1 only asks
		return limit
	}
	return 0
}

// signatureMemory returns how much the heap may have with the signatures of the zones (server.SignerOptions), or zero
// when nothing says it. goLimit is what limitMemory returned: when the operator chose a larger one than it would,
// that does not count, because the system ends the process all the same. Outside of a container, the limit comes from
// the memory of the machine.
func (s *system) signatureMemory(goLimit int64) int64 {
	least := int64(0)
	for _, limit := range []int64{goLimit, containerMemory(s.root) / 8 * 5, machineMemory(s.root) / 8 * 5} {
		if limit > 0 && (least == 0 || limit < least) {
			least = limit
		}
	}
	return least
}

// machineMemory returns the memory of the machine, or zero outside of Linux.
func machineMemory(root fs.FS) int64 {
	text, err := fs.ReadFile(root, "proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(text)) {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "MemTotal:" && f[2] == "kB" {
			if n, err := strconv.ParseInt(f[1], 10, 64); err == nil && n > 0 && n < math.MaxInt64>>10 {
				return n << 10
			}
		}
	}
	return 0
}

// containerMemory returns the limit of memory of the control group of the process, or of the nearest one above it that
// has any, or zero. root is the root of the file system.
func containerMemory(root fs.FS) int64 {
	text, err := fs.ReadFile(root, "proc/self/cgroup")
	if err != nil {
		return 0 // not Linux
	}
	lowest := int64(0)
	look := func(base, group, file string) {
		for group = path.Join("/", group); ; group = path.Dir(group) {
			if limit := readLimit(root, path.Join(base, group, file)); limit > 0 && (lowest == 0 || limit < lowest) {
				lowest = limit
			}
			if group == "/" {
				return
			}
		}
	}
	for line := range strings.Lines(string(text)) {
		// hierarchy:controllers:group
		parts := strings.SplitN(strings.TrimSpace(line), ":", 3)
		switch {
		case len(parts) < 3:
		case parts[1] == "":
			look("sys/fs/cgroup", parts[2], "memory.max")
		case strings.Contains(","+parts[1]+",", ",memory,"):
			look("sys/fs/cgroup/memory", parts[2], "memory.limit_in_bytes")
		}
	}
	return lowest
}

// readLimit returns what a file of a control group says, or zero when it has no limit: "max" in version 2, and a number
// close to the largest one in version 1.
func readLimit(root fs.FS, name string) int64 {
	text, err := fs.ReadFile(root, name)
	if err != nil {
		return 0
	}
	limit, err := strconv.ParseInt(strings.TrimSpace(string(text)), 10, 64)
	if err != nil || limit >= math.MaxInt64/2 {
		return 0
	}
	return limit
}

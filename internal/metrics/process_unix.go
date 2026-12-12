//go:build unix

package metrics

import (
	"bytes"
	"os"
	"strconv"
	"syscall"
)

// procSelf is the /proc entry of the process on Linux. Tests replace it.
var procSelf = "/proc/self"

// readProcessStats reads the counters of the process from the operating system.
// Resident memory and open file descriptors come from /proc, so they are left out
// where it does not exist, such as on macOS.
func readProcessStats() processStats {
	s := processStats{cpuSeconds: -1, residentBytes: -1, openFDs: -1, maxFDs: -1}

	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		s.cpuSeconds = timevalSeconds(ru.Utime) + timevalSeconds(ru.Stime)
	}
	var lim syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim) == nil {
		s.maxFDs = float64(lim.Cur)
	}
	s.residentBytes = residentBytes(procSelf)
	if entries, err := os.ReadDir(procSelf + "/fd"); err == nil {
		s.openFDs = float64(len(entries))
	}
	return s
}

func timevalSeconds(tv syscall.Timeval) float64 {
	return float64(tv.Sec) + float64(tv.Usec)/1e6
}

// residentBytes reads the resident set size from the statm file of proc, whose second
// field is the number of resident pages. It returns -1 when the file is missing or
// malformed.
func residentBytes(proc string) float64 {
	data, err := os.ReadFile(proc + "/statm") //nolint:gosec // fixed path under /proc, replaced only by tests
	if err != nil {
		return -1
	}
	fields := bytes.Fields(data)
	if len(fields) < 2 {
		return -1
	}
	pages, err := strconv.ParseUint(string(fields[1]), 10, 64)
	if err != nil {
		return -1
	}
	return float64(pages) * float64(os.Getpagesize())
}

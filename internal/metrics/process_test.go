//go:build unix

package metrics

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestProcessCollectorFake(t *testing.T) {
	start := time.Unix(1700000000, 500000000)
	c := processCollector{start: start, read: func() processStats {
		return processStats{cpuSeconds: 1.5, residentBytes: 4096, openFDs: 9, maxFDs: 1024}
	}}
	out := gather(t, c)
	for _, want := range []string{
		"udns_process_start_time_seconds 1.7000000005e+09",
		"udns_process_cpu_seconds_total 1.5",
		"udns_process_resident_memory_bytes 4096",
		"udns_process_open_fds 9",
		"udns_process_max_fds 1024",
		"udns_go_goroutines ",
		"udns_go_memory_bytes ",
		"udns_go_heap_objects_bytes ",
		"udns_go_gc_cycles_total ",
	} {
		if !strings.Contains(out, "\n"+want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	// Counters the system does not provide are left out.
	c.read = func() processStats { return processStats{cpuSeconds: -1, residentBytes: -1, openFDs: -1, maxFDs: -1} }
	out = gather(t, c)
	if strings.Contains(out, "udns_process_cpu") || strings.Contains(out, "udns_process_open_fds") {
		t.Errorf("unavailable counters written:\n%s", out)
	}
}

func TestProcessCollectorReal(t *testing.T) {
	out := gather(t, ProcessCollector(time.Now()))
	for _, want := range []string{"udns_process_cpu_seconds_total ", "udns_process_max_fds ", "udns_go_goroutines "} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if runtime.GOOS == "linux" {
		for _, want := range []string{"udns_process_resident_memory_bytes ", "udns_process_open_fds "} {
			if !strings.Contains(out, want) {
				t.Errorf("missing %q on Linux in:\n%s", want, out)
			}
		}
	}
}

func TestResidentBytes(t *testing.T) {
	dir := t.TempDir()
	if got := residentBytes(dir); got != -1 {
		t.Errorf("missing statm: %v", got)
	}
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "statm"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("100 25 3 1 0 20 0\n")
	if got, want := residentBytes(dir), float64(25*os.Getpagesize()); got != want {
		t.Errorf("residentBytes = %v, want %v", got, want)
	}
	write("100\n")
	if got := residentBytes(dir); got != -1 {
		t.Errorf("short statm: %v", got)
	}
	write("100 x\n")
	if got := residentBytes(dir); got != -1 {
		t.Errorf("malformed statm: %v", got)
	}
}

func TestReadProcessStatsWithFakeProc(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "statm"), []byte("1 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"0", "1", "2"} {
		if err := os.WriteFile(filepath.Join(dir, "fd", name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := procSelf
	procSelf = dir
	t.Cleanup(func() { procSelf = old })

	s := readProcessStats()
	if s.openFDs != 3 || s.residentBytes != float64(2*os.Getpagesize()) || s.cpuSeconds < 0 || s.maxFDs <= 0 {
		t.Errorf("readProcessStats = %+v", s)
	}
}

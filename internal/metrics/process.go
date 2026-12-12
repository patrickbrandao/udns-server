package metrics

import (
	"runtime"
	"runtime/metrics"
	"time"
)

// BuildInfo writes udns_build_info, a constant 1 labeled with the version and commit of
// the binary and the Go version that built it.
func BuildInfo(version, commit string) Collector {
	goVersion := runtime.Version()
	return CollectorFunc(func(w *Writer) {
		w.Family("udns_build_info", "Version and commit of the binary, and the Go version that built it.", Gauge)
		w.Sample(1, L("version", version), L("commit", commit), L("go", goVersion))
	})
}

// processStats are the operating system counters of the process. A field is negative
// when the system does not provide it.
type processStats struct {
	cpuSeconds    float64
	residentBytes float64
	openFDs       float64
	maxFDs        float64
}

// runtimeSamples are the Go runtime metrics written by ProcessCollector.
var runtimeSamples = []struct {
	key, name, help string
	typ             Type
}{
	{"/sched/goroutines:goroutines", "udns_go_goroutines", "Goroutines that currently exist.", Gauge},
	{"/memory/classes/total:bytes", "udns_go_memory_bytes", "Memory mapped by the Go runtime, in bytes.", Gauge},
	{"/memory/classes/heap/objects:bytes", "udns_go_heap_objects_bytes",
		"Memory occupied by live and not yet freed heap objects, in bytes.", Gauge},
	{"/gc/cycles/total:gc-cycles", "udns_go_gc_cycles_total", "Completed garbage collection cycles.", Counter},
}

// ProcessCollector writes the metrics of the process: start time, CPU time, resident
// memory, open and maximum file descriptors, and Go runtime metrics. A metric the
// operating system does not provide is left out. start is the time the process started.
func ProcessCollector(start time.Time) Collector {
	return processCollector{start: start, read: readProcessStats}
}

type processCollector struct {
	start time.Time
	read  func() processStats
}

func (c processCollector) Collect(w *Writer) {
	w.Family("udns_process_start_time_seconds", "Start time of the process, in seconds since the Unix epoch.", Gauge)
	w.Sample(float64(c.start.UnixNano()) / 1e9)

	s := c.read()
	optional := func(name, help string, typ Type, v float64) {
		if v >= 0 {
			w.Family(name, help, typ)
			w.Sample(v)
		}
	}
	optional("udns_process_cpu_seconds_total", "User and system CPU time of the process, in seconds.", Counter,
		s.cpuSeconds)
	optional("udns_process_resident_memory_bytes", "Resident memory of the process, in bytes.", Gauge,
		s.residentBytes)
	optional("udns_process_open_fds", "Open file descriptors of the process.", Gauge, s.openFDs)
	optional("udns_process_max_fds", "Maximum number of open file descriptors of the process.", Gauge, s.maxFDs)

	samples := make([]metrics.Sample, len(runtimeSamples))
	for i, r := range runtimeSamples {
		samples[i].Name = r.key
	}
	metrics.Read(samples)
	for i, r := range runtimeSamples {
		var v float64
		switch samples[i].Value.Kind() {
		case metrics.KindUint64:
			v = float64(samples[i].Value.Uint64())
		case metrics.KindFloat64:
			v = samples[i].Value.Float64()
		default:
			// Not supported by this Go version.
			continue
		}
		w.Family(r.name, r.help, r.typ)
		w.Sample(v)
	}
}

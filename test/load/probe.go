package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"time"
)

// probeResult captures the machine reference measured concurrently during a load run.
// RefUnitUS is the median duration (in microseconds) of one fixed CPU/cache reference unit;
// MachineSleepP99MS is the 99th-percentile wake-up lateness of a 1 ms sleep (host scheduling jitter).
type probeResult struct {
	Samples           int     `json:"samples"`
	RefUnitUS         float64 `json:"ref_unit_us"`
	MachineSleepP50MS float64 `json:"machine_sleep_p50_ms"`
	MachineSleepP99MS float64 `json:"machine_sleep_p99_ms"`
}

// referenceKernel holds pre-allocated state for a deterministic CPU + cache workload whose cost
// scales with host CPU speed and contention, independently of udns-server code.
type referenceKernel struct {
	table [][16]byte
	sink  uint64
}

func newReferenceKernel() *referenceKernel {
	const entries = 50_000
	table := make([][16]byte, entries)
	var buf [8]byte
	for i := range entries {
		binary.BigEndian.PutUint64(buf[:], uint64(i)*0x9e3779b97f4a7c15)
		sum := sha256.Sum256(buf[:])
		copy(table[i][:], sum[:16])
	}
	sort.Slice(table, func(i, j int) bool {
		return bytes.Compare(table[i][:], table[j][:]) < 0
	})
	return &referenceKernel{table: table}
}

// runUnit performs a fixed amount of sorted-table binary searches, SHA-256 hashing, and wire-like
// byte copies, returning the elapsed duration.
func (k *referenceKernel) runUnit(seed uint64) time.Duration {
	const iters = 128
	var scratch [256]byte
	var key [16]byte
	start := time.Now()
	acc := seed
	for i := range iters {
		binary.BigEndian.PutUint64(scratch[:8], acc+uint64(i))
		sum := sha256.Sum256(scratch[:64])
		copy(key[:], sum[:16])
		idx := sort.Search(len(k.table), func(j int) bool {
			return bytes.Compare(k.table[j][:], key[:]) >= 0
		})
		if idx < len(k.table) {
			copy(scratch[64:80], k.table[idx][:])
			acc ^= binary.BigEndian.Uint64(scratch[64:72])
		} else {
			acc ^= binary.BigEndian.Uint64(sum[:8])
		}
	}
	k.sink ^= acc
	return time.Since(start)
}

// runProbe measures machine sleep wake-up lateness and reference CPU unit cost repeatedly for
// duration (or until ctx is canceled).
func runProbe(ctx context.Context, duration time.Duration) probeResult {
	k := newReferenceKernel()
	// Warmup a few units so caches and frequency scaling settle.
	for i := range 10 {
		_ = k.runUnit(uint64(i))
	}

	end := time.Now().Add(duration)
	var sleepLate []time.Duration
	var cpuUnits []time.Duration
	var seq uint64

	for time.Now().Before(end) {
		if ctx.Err() != nil {
			break
		}
		// 1. Measure 1 ms sleep wake-up lateness.
		t0 := time.Now()
		timer := time.NewTimer(time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			goto done
		}
		late := time.Since(t0) - time.Millisecond
		if late < 0 {
			late = 0
		}
		sleepLate = append(sleepLate, late)

		// 2. Measure one deterministic CPU/cache reference unit.
		seq++
		cpuUnits = append(cpuUnits, k.runUnit(seq))

		// Rest ~15 ms so the probe uses only a tiny fraction of one host core.
		rest := time.NewTimer(15 * time.Millisecond)
		select {
		case <-rest.C:
		case <-ctx.Done():
			rest.Stop()
			goto done
		}
	}

done:
	res := probeResult{Samples: len(cpuUnits)}
	if len(cpuUnits) > 0 {
		slices.Sort(cpuUnits)
		res.RefUnitUS = float64(cpuUnits[len(cpuUnits)/2]) / float64(time.Microsecond)
	}
	if len(sleepLate) > 0 {
		slices.Sort(sleepLate)
		res.MachineSleepP50MS = float64(sleepLate[len(sleepLate)/2]) / float64(time.Millisecond)
		res.MachineSleepP99MS = float64(sleepLate[(len(sleepLate)*99)/100]) / float64(time.Millisecond)
	}
	return res
}

func writeProbeFile(path string, res probeResult, out io.Writer) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if path != "" {
		if err := os.WriteFile(path, b, 0o644); err != nil { //nolint:gosec // G306: shared probe output file in temp dir
			return err
		}
	}
	_, err = out.Write(b)
	return err
}

func readProbeFile(path string) (probeResult, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: probe file path passed by test harness
	if err != nil {
		return probeResult{}, fmt.Errorf("read probe file %s: %w", path, err)
	}
	var res probeResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return probeResult{}, fmt.Errorf("parse probe file %s: %w", path, err)
	}
	return res, nil
}

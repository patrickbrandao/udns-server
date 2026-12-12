//go:build race

package log

// raceEnabled reports whether the tests run with the race detector, which makes
// sync.Pool drop items on purpose and so adds allocations.
const raceEnabled = true

// stuckGeneralMemory is the memory limit of the general entry queue in
// TestMemoryBoundedWithStuckDestination: a quarter of the one without the race detector,
// which makes each copy of a text slower.
const stuckGeneralMemory = 4 << 20

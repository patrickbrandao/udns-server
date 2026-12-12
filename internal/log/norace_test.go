//go:build !race

package log

// raceEnabled reports whether the tests run with the race detector.
const raceEnabled = false

// stuckGeneralMemory is the memory limit of the general entry queue in
// TestMemoryBoundedWithStuckDestination.
const stuckGeneralMemory = 16 << 20

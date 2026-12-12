//go:build race

package log

// raceEnabled reports whether the tests run with the race detector, which makes
// sync.Pool drop items on purpose and so adds allocations.
const raceEnabled = true

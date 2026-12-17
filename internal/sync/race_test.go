//go:build race

package sync

// raceEnabled reports whether the tests run with the race detector. It makes pure-Go SQLite
// tens of times slower under heavy parallel test load; strict wall-clock SLAs run without it
// in `go test ./internal/sync` and in the test stage of the Docker image.
const raceEnabled = true

//go:build race

package store

// raceEnabled reports whether the tests run with the race detector. It makes SQLite, which is
// Go code here, tens of times slower: the tests of orders try only a few then. All of them run
// without it, in the test stage of the Docker image.
const raceEnabled = true

//go:build !unix

package metrics

// readProcessStats leaves out the operating system counters where the server is not
// supported; only Linux is (D-0027).
func readProcessStats() processStats {
	return processStats{cpuSeconds: -1, residentBytes: -1, openFDs: -1, maxFDs: -1}
}

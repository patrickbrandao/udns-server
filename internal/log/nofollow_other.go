//go:build !unix

package log

// oNoFollow is zero where the system has no O_NOFOLLOW. The server runs on Linux
// (D-0027); this file only lets the package build on other systems.
const oNoFollow = 0

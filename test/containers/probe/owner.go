package main

import (
	"io/fs"
	"syscall"
)

// owner returns the user and group that own a file, or -1 when the system does not say.
func owner(info fs.FileInfo) (uid, gid int64) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, -1
	}
	return int64(st.Uid), int64(st.Gid)
}

//go:build unix

package log

import "syscall"

// oNoFollow makes an open fail when the last part of the path is a symbolic link: a log
// file is never a link (D-0053).
const oNoFollow = syscall.O_NOFOLLOW

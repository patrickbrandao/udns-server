package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

func init() {
	linuxIPC.mqueue = createMqueue
	linuxIPC.sysv = createSysv
}

// createMqueue tries to create a POSIX message queue with mq_open(2), as a program would
// without /dev/mqueue, and removes it at once.
func createMqueue() record {
	name, err := syscall.BytePtrFromString(fmt.Sprintf("udns-probe-%d", os.Getpid()))
	if err != nil {
		return record{Check: "mqueue", Detail: err.Error()}
	}
	// The name pointer is passed to the system call directly, as the unsafe rules allow.
	fd, _, errno := syscall.Syscall6(syscall.SYS_MQ_OPEN, uintptr(unsafe.Pointer(name)), //nolint:gosec // G103: audited, see above
		uintptr(syscall.O_RDWR|syscall.O_CREAT|syscall.O_EXCL), 0o600, 0, 0, 0)
	if errno != 0 {
		return record{Check: "mqueue", Detail: "mq_open: " + errno.Error()}
	}
	_ = syscall.Close(int(fd))
	_, _, errno = syscall.Syscall(syscall.SYS_MQ_UNLINK, uintptr(unsafe.Pointer(name)), 0, 0) //nolint:gosec // G103: audited, as above
	if errno != 0 {
		return record{Check: "mqueue", OK: true, Detail: "created a message queue; mq_unlink: " + errno.Error()}
	}
	return record{Check: "mqueue", OK: true, Detail: "created a message queue"}
}

// System V IPC constants of <sys/ipc.h>, the same on amd64 and arm64.
const (
	ipcPrivate = 0
	ipcCreat   = 0o1000
	ipcRmid    = 0
)

// createSysv tries to create System V shared memory, a message queue and a semaphore set
// (shmget, msgget and semget with IPC_PRIVATE), and removes what it created.
func createSysv() []record {
	type call struct {
		name   string
		get    func() (uintptr, syscall.Errno)
		remove func(id uintptr) syscall.Errno
	}
	calls := []call{
		{"shmget", func() (uintptr, syscall.Errno) {
			id, _, e := syscall.Syscall(syscall.SYS_SHMGET, ipcPrivate, 4096, ipcCreat|0o600)
			return id, e
		}, func(id uintptr) syscall.Errno {
			_, _, e := syscall.Syscall(syscall.SYS_SHMCTL, id, ipcRmid, 0)
			return e
		}},
		{"msgget", func() (uintptr, syscall.Errno) {
			id, _, e := syscall.Syscall(syscall.SYS_MSGGET, ipcPrivate, ipcCreat|0o600, 0)
			return id, e
		}, func(id uintptr) syscall.Errno {
			_, _, e := syscall.Syscall(syscall.SYS_MSGCTL, id, ipcRmid, 0)
			return e
		}},
		{"semget", func() (uintptr, syscall.Errno) {
			id, _, e := syscall.Syscall(syscall.SYS_SEMGET, ipcPrivate, 1, ipcCreat|0o600)
			return id, e
		}, func(id uintptr) syscall.Errno {
			_, _, e := syscall.Syscall6(syscall.SYS_SEMCTL, id, 0, ipcRmid, 0, 0, 0)
			return e
		}},
	}
	recs := make([]record, 0, len(calls))
	for _, c := range calls {
		id, errno := c.get()
		if errno != 0 {
			recs = append(recs, record{Check: "sysv", Path: c.name, Detail: c.name + ": " + errno.Error()})
			continue
		}
		detail := "created"
		if e := c.remove(id); e != 0 {
			detail += "; could not remove it: " + e.Error()
		}
		recs = append(recs, record{Check: "sysv", Path: c.name, OK: true, Detail: detail})
	}
	return recs
}

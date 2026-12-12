//go:build !linux

package main

// mqueueRecord reports that POSIX message queues are tested on Linux only.
func mqueueRecord() record {
	return record{Check: "mqueue", Detail: "not tested: Linux only"}
}

// sysvRecords reports that System V IPC is tested on Linux only.
func sysvRecords() []record {
	return []record{{Check: "sysv", Detail: "not tested: Linux only"}}
}

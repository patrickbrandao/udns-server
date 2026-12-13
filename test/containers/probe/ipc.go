package main

// notTested starts the detail of a check that the probe did not run.
const notTested = "not tested"

// linuxIPC holds the IPC checks that only Linux has. ipc_linux.go sets them; on any other
// system they stay nil. The records say so from here, in a file that every system builds: a
// file for the other systems only (//go:build !linux) would be built by no step of make check
// on a Linux machine.
var linuxIPC struct {
	mqueue func() record
	sysv   func() []record
}

// mqueueRecord runs the check of POSIX message queues, or reports that it did not run.
func mqueueRecord(check func() record) record {
	if check == nil {
		return record{Check: "mqueue", Detail: notTested + ": Linux only"}
	}
	return check()
}

// sysvRecords runs the checks of System V IPC, or reports that they did not run.
func sysvRecords(checks func() []record) []record {
	if checks == nil {
		return []record{{Check: "sysv", Detail: notTested + ": Linux only"}}
	}
	return checks()
}

// Package log writes the server logs through in-memory queues (specs/014).
//
// A record goes first to one of two bounded queues: the general queue (service, query
// and debug records) or the security queue (logins, permissions, TSIG, refused
// synchronization and audit). Writing to a queue never blocks: when it is full, the
// record is discarded and counted. Each queue has its own goroutine that encodes the
// record as one JSON line and hands it to the output queue of every destination of its
// type. Each destination writes from its own goroutine, so a slow or stuck destination
// only fills its own output queue and never delays the others, nor the caller.
//
// Every queue is limited in records and in memory, and a record is at most
// MaxRecordSize long, so the memory of the logs stays bounded with any destination
// stuck. Log copies the message and the keys and texts of the fields into one block of
// the record, charged to its queue, so a record holds no memory of the caller: a key or a
// value may be part of a larger block, such as a packet. It copies only what the line can
// show: no text past MaxRecordSize, and, once the dispatcher has seen the key, no value of
// a key that names a secret. Every record is counted once: dropped by a queue, or written
// or failed by its destination.
//
// Destinations are a file per log type with rotation by size and age, the local syslog
// socket, a remote syslog server (RFC 5424 over UDP, TCP or TLS) and the standard output.
//
// The package receives its options by parameter and does not read the configuration.
package log

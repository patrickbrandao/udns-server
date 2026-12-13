// Package dns reads and writes DNS messages: header, question, resource records, names
// with compression and EDNS(0). It follows the RFCs listed in specs/005 and uses no other
// internal package and no DNS library (D-0024).
//
// # Reading
//
// Message.Unpack checks a whole message, in memory that does not depend on what the message
// claims to hold, and gives access to it. It never panics, whatever the bytes. The errors
// say what to do with the message:
//
//   - ErrHeader: there is no readable header, so the message can only be dropped;
//   - any other error matches ErrFormat: Message.Header is set, and the answer is FORMERR.
//
// # Writing
//
// Builder writes into a buffer of the caller, whose length is the size limit, and does not
// allocate. A record is written whole or not at all, and the OPT record always fits.
//
// # Records of unknown types
//
// Record.Data holds the RDATA with its names uncompressed, so that it means the same outside
// the message it came from. Only the types in which RFC 3597, section 4, lets a name be
// compressed are looked into; the RDATA of any other type is kept as it came.
package dns

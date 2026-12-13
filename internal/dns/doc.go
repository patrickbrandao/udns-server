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
// A server calls CheckHeader before, which refuses from the header alone the queries that no
// client sends. Message.Records, which copies the records with their names whole, is for a
// message that the server trusts: in a DNS UPDATE, only after the TSIG record is checked.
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
//
// # Data of records
//
// ParseData and AppendData convert the RDATA of a record from and to text, in the form of the
// RFC of its type, and ValidateData checks it. NewRRset and ParseRRset make a set of records,
// and their errors say which record and which field is wrong, without repeating the input. The
// data of a set never changes: it is copied on the way in, and by RRset.Records on the way out.
// Message.Unpack does not do those checks: what comes from the network and is going to be
// stored has to go through ValidateData or NewRRset.
//
// # Zones
//
// NewZone makes a zone from its sets, ready to be looked up by any number of goroutines, and says
// what is wrong with it. NewZones puts the zones of a server together. Neither ever changes.
// Zone.Lookup tells what answers a question, and not how the message is: that is in
// internal/server.
//
// # Canonical form
//
// Name.Compare, AppendCanonicalData and RRset.AppendCanonical give the canonical order and form
// that DNSSEC signs (RFC 4034, section 6).
//
// # Signed messages
//
// Message.VerifyTSIG verifies the signature of a request, before any use of its records, and
// returns what signs the answer: TSIG.Len is the space to reserve in the Builder, and TSIG.Sign
// adds the record to the finished message. A TSIGKey never shows its secret.
package dns

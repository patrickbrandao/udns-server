// Package dnssec signs zones (specs/006): the key of a zone, the signatures of its records, and the
// chain of NSEC3 or NSEC records that proves what the zone does not have. It has no database, no
// network and no clock, and uses no DNS library (D-0024).
//
// # Keys
//
// Each zone has a single key (D-0014), of ECDSA P-256 with SHA-256 (D-0015). A PrivateKey never
// shows its secret: not in text, whatever the verb of fmt, and not in JSON. Only
// PrivateKey.Secret gives it, to be stored.
//
// # Signing a zone
//
// The zone that is signed is a dns.Zone that has, at its own name, the sets that ApexSets makes: the
// DNSKEY records and, with NSEC3, the NSEC3PARAM one. Start compares it with the same zone as it was
// signed before, and takes from there every signature that is still of the same data. Sign makes
// the missing ones, as many at a time as asked, and Renew makes again the ones that end soon.
// Finish returns the signed zone, which never changes: an edit, or a renewal, makes another.
//
//	s, err := dnssec.Start(zone, config, old)
//	for s.Missing() > 0 && err == nil {
//		err = s.Sign(now, 1000)
//	}
//	signed, err := s.Finish()
//
// Zone.Signatures, Zone.Denial and Zone.Link give what goes in an answer.
//
// Each server signs its own copy of the zone, with the same key (D-0013). Two signatures of the same
// records are different, and both are good.
//
// # Checking
//
// The package validate, in a folder of this one, checks signatures and proofs. It shares no code
// with this one, so that a defect here is not also there.
package dnssec

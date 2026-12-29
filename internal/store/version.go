package store

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"time"
)

// versionSize is the size of a version in the database.
const versionSize = 16

// maxVersionTime is the last time that a version may have, in 2106: its seconds still fit the
// serial of a SOA record. It is far from the limit of 48 bits, so a wrong or forged version
// cannot leave the servers without versions to give.
const maxVersionTime = 1000<<32 - 1

// aheadLimit is how far ahead of the local clock, in milliseconds, a received version may be before the clocks
// are reported as divergent (specs/007).
const aheadLimit = 10_000

// maxAhead is how far ahead of the local clock, in milliseconds, a received version may be to be
// applied now (specs/007). Every server would give versions after it from then on: a single absurd
// one would leave the whole group without versions to give.
const maxAhead = 24 * 60 * 60 * 1000

// ErrClock: no version can be made, because the clock of this server, or the one of the server
// that made the last version seen, is past 2106.
var ErrClock = errors.New("the clock of a server is past the year 2106")

// Version says which of two values of an item is the newer one, in every server: a hybrid
// logical clock (D-0009). The zero value is "never", older than every other version.
type Version struct {
	Time    uint64 // milliseconds since 1970, in UTC; at most 48 bits
	Counter uint16
	Server  ServerID // the server that made it
}

// IsZero reports whether v is "never".
func (v Version) IsZero() bool { return v == Version{} }

// Less reports whether v is older than o.
func (v Version) Less(o Version) bool {
	if v.Time != o.Time {
		return v.Time < o.Time
	}
	if v.Counter != o.Counter {
		return v.Counter < o.Counter
	}
	return v.Server < o.Server
}

// Serial returns the serial of the SOA record of a zone whose newest version is v.
func (v Version) Serial() uint32 { return uint32(min(v.Time/1000, math.MaxUint32)) }

// String returns the version as 32 hexadecimal digits, whose order is the one of the versions.
func (v Version) String() string { return hex.EncodeToString(v.bytes()) }

// ParseVersion reads what String writes.
func ParseVersion(s string) (Version, error) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != versionSize {
		return Version{}, errors.New("a version has 32 hexadecimal digits")
	}
	return versionOf(b), nil
}

// VersionAt returns the last version of an instant: every version made until then, by a server
// whose clock is right, is not newer.
func VersionAt(t time.Time) Version {
	return Version{Time: milliseconds(t), Counter: math.MaxUint16, Server: math.MaxUint64}
}

func milliseconds(t time.Time) uint64 { return uint64(min(max(t.UnixMilli(), 0), maxVersionTime+1)) }

// bytes returns the version as it is in the database.
func (v Version) bytes() []byte {
	b := binary.BigEndian.AppendUint64(nil, v.Time<<16|uint64(v.Counter))
	return binary.BigEndian.AppendUint64(b, uint64(v.Server))
}

func versionOf(b []byte) Version {
	first := binary.BigEndian.Uint64(b)
	return Version{
		Time:    first >> 16,
		Counter: uint16(first & math.MaxUint16),
		Server:  ServerID(binary.BigEndian.Uint64(b[8:])),
	}
}

// Scan reads a version from the database.
func (v *Version) Scan(src any) error {
	b, ok := src.([]byte)
	if !ok || len(b) != versionSize {
		return fmt.Errorf("%w: a version is not valid", ErrCorrupt)
	}
	*v = versionOf(b)
	return nil
}

// Creations has the version of the creation of the zone, the account, and the record group that
// an item belongs to, or is. Any dimension that its kind does not have is "never". Who made a
// change did it on the zone, account, or group of these creations: on another one of the same
// name, it has no effect.
type Creations struct{ Zone, Account, Group Version }

// void reports whether what was made under c has no effect, given the floors of its zone,
// account, and record group.
func (c Creations) void(floor Creations) bool {
	return c.Zone.Less(floor.Zone) || c.Account.Less(floor.Account) || c.Group.Less(floor.Group)
}

// within reports whether every floor that makes o void makes c void too.
func (c Creations) within(o Creations) bool {
	return !o.Zone.Less(c.Zone) && !o.Account.Less(c.Account) && !o.Group.Less(c.Group)
}

func (id ServerID) bytes() []byte { return binary.BigEndian.AppendUint64(nil, uint64(id)) }

// Scan reads the identity of a server from the database.
func (id *ServerID) Scan(src any) error {
	b, ok := src.([]byte)
	if !ok || len(b) != 8 {
		return fmt.Errorf("%w: the identity of a server is not valid", ErrCorrupt)
	}
	*id = ServerID(binary.BigEndian.Uint64(b))
	return nil
}

// nextVersion returns the version of a change made now by a server that has seen last: newer
// than it, whatever the clock says (specs/007).
func nextVersion(last Version, now time.Time, server ServerID) (Version, error) {
	v := Version{Time: milliseconds(now), Server: server}
	if v.Time <= last.Time {
		v.Time = last.Time
		if last.Counter == math.MaxUint16 {
			v.Time++
		} else {
			v.Counter = last.Counter + 1
		}
	}
	if v.Time > maxVersionTime {
		return Version{}, ErrClock
	}
	return v, nil
}

// before returns the last version that is older than v, which is one that a server made.
func (v Version) before() Version {
	v.Server-- // it is never zero
	return v
}

func newer(a, b Version) Version {
	if a.Less(b) {
		return b
	}
	return a
}

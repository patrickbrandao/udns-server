package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// The reserve of an item has a limit, which only a server with a defect gets to: hundreds of changes of one set, where
// the older each one is, the newer is the creation of the zone that it says that it was made under. Each deletion
// of the zone voids then only the newest ones. Some data folders begin with more than the reserve of crowdSet takes, and the script
// goes on with the other changes and with the deletions, in any order, between its own steps. The zone never
// exists, so that nothing else of the script touches it.
const (
	crowdServer store.ServerID = 0xe0e0e0e0e0e0e0e0 // makes the changes
	crowdVoider store.ServerID = 0xf0f0f0f0f0f0f0f0 // and this one, the deletions

	crowdFirst   = maxReserve + 11 // the changes in the folder: the one that counts, the reserve, and 10 more
	crowdCount   = crowdFirst + 60
	crowdVoids   = 24
	crowdPerVoid = 3 // changes
	crowdTime    = 1_000_000
)

var crowdSet = zoneKey(zoneCount+1).set("n0.", dns.TypeTXT)

// crowds reports whether the folder is one of these.
func (m *model) crowds() bool { return len(m.received[crowdServer]) > 0 }

// crowdChange returns the change of a number, from 1.
func crowdChange(number int) *step {
	n := uint64(number) //nolint:gosec // G115: small and positive
	c := change{Key: crowdSet, Op: store.OpPut, Value: value{TTL: 60, Data: [][]byte{append([]byte{9}, fmt.Sprintf("change%03d", number)...)}},
		Created: store.Creations{Zone: store.Version{Time: crowdTime + crowdCount - n, Server: crowdServer}}}
	if number%10 == 0 {
		c.Op, c.Value = store.OpDelete, value{}
	}
	return &step{Author: fmt.Sprintf("crowd change %d", number), Origin: crowdServer, Seq: n, Source: sources[number%len(sources)],
		Version: store.Version{Time: 2*crowdTime + n, Server: crowdServer}, Time: n, Changes: []change{c}}
}

// crowdVoid returns a deletion of the zone.
func crowdVoid(number int) *step {
	n := uint64(number) //nolint:gosec // G115: small and positive
	return &step{Author: fmt.Sprintf("crowd deletion %d", number), Origin: crowdVoider, Seq: n, Source: store.SourceCLI,
		Version: store.Version{Time: crowdTime + crowdPerVoid*n, Server: crowdVoider}, Time: n,
		Changes: []change{{Key: crowdSet.zone(), Op: store.OpDelete, Created: store.Creations{Zone: store.Version{Time: 1, Server: crowdVoider}}}}}
}

// crowd returns one more of the changes or of the deletions, or nil when there are no more.
func (a *author) crowd() *step {
	var left []int
	for n := 1; n <= crowdCount; n++ {
		if !a.m.received[crowdServer][uint64(n)] {
			left = append(left, n)
		}
	}
	if voids := len(a.m.received[crowdVoider]); voids < crowdVoids && (len(left) == 0 || a.IntN(4) == 0) {
		return crowdVoid(voids + 1)
	}
	if len(left) == 0 {
		return nil
	}
	return crowdChange(pick(a, left))
}

// crowdStart returns the changes that are in the folder from the beginning: about one in six is left for later, at equal
// distances, so that some of these are newer than all the ones in reserve and others are older.
func crowdStart() (out []*step) {
	left := crowdCount - crowdFirst
	for n := 1; n <= crowdCount; n++ {
		if n*left/crowdCount == (n-1)*left/crowdCount {
			out = append(out, crowdChange(n))
		}
	}
	return out
}

// crowdModel returns the model of the folder.
func crowdModel(local store.ServerID) *model {
	m := newModel()
	for _, s := range crowdStart() {
		m.apply(s, s.Version, local)
	}
	m.steps, m.paths = 0, [pathCount]int{} // none of it is of the script
	return m
}

// makeCrowd copies to dir a data folder with the reserve full. It is made once, in base.
func (r *runner) makeCrowd(ctx context.Context, dir string) (store.ServerID, error) {
	base := filepath.Join(r.dir, "crowd")
	if r.crowdID == 0 {
		s, err := store.Open(ctx, base)
		if err != nil {
			return 0, err
		}
		for _, next := range crowdStart() {
			if _, err := next.run(ctx, s); err != nil {
				return 0, errors.Join(err, s.Close())
			}
		}
		r.crowdID = s.ServerID()
		if err := s.Close(); err != nil {
			return 0, err
		}
	}
	return r.crowdID, copyFolder(base, dir)
}

// checkDisplaced compares the mark of the changes that did not fit the reserve. All the ones that it would have with
// more room need it, or the next deletion would lose them. Which other ones have it depends on the order in
// which they came: they have to be of an item that had too many, and not be in the reserve nor count.
func (m *model) checkDisplaced(marked map[rowID]bool) error {
	for k := range m.crowded {
		for _, f := range m.displaced(k) {
			if id := (rowID{"change", k, f.version.String()}); !marked[id] {
				return fmt.Errorf("the change of %s did not fit the reserve, and has no mark of it (displaced)", id)
			}
		}
	}
	for id := range marked {
		here := false
		if f := m.current(id.key); f != nil {
			for _, f := range append(m.reserve(id.key), *f) {
				here = here || f.version.String() == id.version
			}
		}
		if !m.crowded[id.key] || here {
			return fmt.Errorf("the change of %s has the mark of the ones that did not fit the reserve (displaced), and it did", id)
		}
	}
	return nil
}

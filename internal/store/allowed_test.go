package store

import (
	"context"
	"errors"
	"testing"

	"github.com/patrickbrandao/udns-server/internal/dns"
)

// Who asks for a change is asked again in the turn of the change to be written: with the connection that writes in hand, after
// all that was written before, and before anything else of the change is looked at.
func TestAllowed(t *testing.T) {
	s := newServer(t)
	s.turns = make(chan struct{}, 1) // what it reads does not wait for the turn of the change
	www := func(text string) EditItem { return rr(testZone, "www", dns.TypeA, text) }
	s.commit(t, newZone(testZone, www("192.0.2.1"))...)
	set, last := www("192.0.2.2").Key, s.commit(t, www("192.0.2.2")).Version
	refused := errors.New("refused")

	for what, change := range map[string]func(context.Context, func(context.Context) error) error{
		"an edit": func(ctx context.Context, allowed func(context.Context) error) error {
			e := Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{www("192.0.2.3")}, Allowed: allowed}
			_, err := s.Commit(ctx, e)
			return err
		},
		"the preview of an edit": func(ctx context.Context, allowed func(context.Context) error) error {
			_, err := s.Preview(ctx, Edit{Author: "ana", Source: SourceWeb, Items: []EditItem{www("192.0.2.3")}, Allowed: allowed})
			return err
		},
		"a restoration": func(ctx context.Context, allowed func(context.Context) error) error {
			_, err := s.Restore(ctx, Restore{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Scope: RestoreBatch, Batch: last, Allowed: allowed})
			return err
		},
		"the preview of a restoration": func(ctx context.Context, allowed func(context.Context) error) error {
			_, err := s.PreviewRestore(ctx, Restore{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Scope: RestoreBatch, Batch: last, Allowed: allowed})
			return err
		},
		"DNSSEC": func(ctx context.Context, allowed func(context.Context) error) error {
			_, err := s.ChangeDNSSEC(ctx, DNSSECChange{Author: "ana", Source: SourceWeb, Zone: testZoneKey, Base: Version{Time: 1}, Action: EnableDNSSEC,
				NewKey: NewDNSSECKey{Algorithm: 13, PublicKey: []byte("public"), Private: Private("private")}, Allowed: allowed})
			return err
		},
	} {
		asked := 0
		// Each of them is over an old version: the refusal comes before the conflict.
		s.unchanged(t, what, func() {
			err := change(t.Context(), func(ctx context.Context) error {
				asked++
				if n := s.writer.Stats().InUse; n != 1 {
					t.Errorf("%s: asked with %d connections that write in use", what, n)
				}
				// It may read: what was confirmed before is there.
				if item, err := s.Item(ctx, set); err != nil || item.Version != last {
					t.Errorf("%s: it sees %v %v, and not the last change", what, item.Version, err)
				}
				return refused
			})
			if !errors.Is(err, refused) || asked != 1 {
				t.Errorf("%s: got %v, asked %d times", what, err, asked)
			}
		})
		if err := change(t.Context(), func(context.Context) error { return nil }); errors.Is(err, refused) {
			t.Errorf("%s, allowed: %v", what, err)
		}
		if n := s.writer.Stats().InUse; n != 0 {
			t.Errorf("%s left the connection that writes in use", what)
		}
		last = s.item(t, set).Version
	}
}

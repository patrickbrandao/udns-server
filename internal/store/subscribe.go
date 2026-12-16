package store

import "sync"

// maxPending is the largest number of keys that a Subscription keeps for who does not take them.
const maxPending = 4096

// Subscription tells what changes in the store from the moment it is made. It only has what
// changed, not the values: whoever wants them reads them, as they are then.
//
// Who is slow to take the changes delays nobody, and they do not pile up: a key is kept once,
// however many times it changes, and beyond 4096 keys they all give place to Changes.Missed.
type Subscription struct {
	store *Store
	ready chan struct{}

	mu      sync.Mutex
	seen    map[Key]struct{}
	pending Changes
}

// Changes is what changed since the last call of Subscription.Take.
type Changes struct {
	// Keys are as in Result.Changed, each one once. There are none when all the changes of a
	// batch of another server lost to newer ones: such a batch still has to go on to the others,
	// and may change the serial of a zone.
	Keys []Key
	// Missed means that too much changed: Keys is empty, and anything may have changed.
	Missed bool
}

// Subscribe returns a Subscription to all that Commit and Apply write from now on. The caller
// must call its Close.
func (s *Store) Subscribe() *Subscription {
	sub := &Subscription{store: s, ready: make(chan struct{}, 1), seen: map[Key]struct{}{}}
	s.subscriptionsMu.Lock()
	defer s.subscriptionsMu.Unlock()
	s.subscriptions[sub] = struct{}{}
	return sub
}

// Ready receives a value when there is something to take. The database and Store.Zones already
// have it. It is never closed.
func (sub *Subscription) Ready() <-chan struct{} { return sub.ready }

// Take returns what changed since the last call. It does not wait.
func (sub *Subscription) Take() Changes {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	taken := sub.pending
	sub.pending = Changes{}
	clear(sub.seen)
	return taken
}

// Close ends the subscription.
func (sub *Subscription) Close() {
	sub.store.subscriptionsMu.Lock()
	defer sub.store.subscriptionsMu.Unlock()
	delete(sub.store.subscriptions, sub)
}

func (sub *Subscription) add(keys []Key) {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	for _, k := range keys {
		if sub.pending.Missed {
			break
		}
		if _, ok := sub.seen[k]; ok {
			continue
		}
		if len(sub.seen) == maxPending {
			sub.pending = Changes{Missed: true}
			clear(sub.seen)
			break
		}
		sub.seen[k] = struct{}{}
		sub.pending.Keys = append(sub.pending.Keys, k)
	}
	select {
	case sub.ready <- struct{}{}:
	default: // it is there already
	}
}

func (sub *Subscription) miss() {
	sub.mu.Lock()
	defer sub.mu.Unlock()
	sub.pending = Changes{Missed: true}
	clear(sub.seen)
	select {
	case sub.ready <- struct{}{}:
	default: // it is there already
	}
}

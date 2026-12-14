package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/patrickbrandao/udns-server/internal/config"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// clock is a simulated clock.
type clock struct {
	mu   sync.Mutex
	time time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.time
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.time = c.time.Add(d)
}

// tester is a server with a fast hash in place of Argon2id.
type tester struct {
	*Manager
	t     *testing.T
	store *store.Store
	clock *clock
	// derived counts the hashes, and lastParams and lastSize have the costs of the last one and the
	// size of its password.
	derived    atomic.Int64
	lastParams atomic.Pointer[params]
	lastSize   atomic.Int64
	changed    chan struct{}
	waiting    *waitingStore
}

// waitingStore is the store of a Manager. whileWaiting, when not nil, is called once, when a change begins to wait for its
// turn to be written: what it writes comes before.
type waitingStore struct {
	*store.Store
	whileWaiting func()
	// reads counts the lists of items that were read.
	reads atomic.Int64
	// broken, when not nil, is the error of reading them.
	broken error
}

func (s *waitingStore) Commit(ctx context.Context, e store.Edit) (store.Result, error) {
	if f := s.whileWaiting; f != nil {
		s.whileWaiting = nil
		f()
	}
	return s.Store.Commit(ctx, e)
}

func (s *waitingStore) Items(ctx context.Context, q store.Query) ([]store.Item, error) {
	s.reads.Add(1)
	if s.broken != nil {
		return nil, s.broken
	}
	return s.Store.Items(ctx, q)
}

// alter changes what the store has of an account, as a batch of another server would: without waiting for the changes that this
// one is making.
func (x *tester) alter(name string, change func(*accountData)) {
	x.t.Helper()
	item := must[store.Item](x.t)(x.store.Item(x.t.Context(), accountKey(name)))
	var data accountData
	if err := json.Unmarshal(item.Value.Data, &data); err != nil {
		x.t.Fatal(err)
	}
	change(&data)
	must[store.Result](x.t)(x.store.Commit(x.t.Context(), store.Edit{Author: "test", Source: store.SourceCLI, Items: []store.EditItem{
		{Key: item.Key, Base: item.Version, Value: store.Value{Data: must[[]byte](x.t)(json.Marshal(data))}}}}))
}

const testPassword = "correct horse battery"

var (
	zoneA, zoneB = mustName("a.example."), mustName("b.example.")
	someone      = netip.MustParseAddr("192.0.2.1")
)

func mustName(s string) dns.Name {
	n, err := dns.ParseName(s)
	if err != nil {
		panic(err)
	}
	return n
}

// client returns the address of the client number i.
func client(i int) netip.Addr {
	return netip.MustParseAddr(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&0xff, i&0xff))
}

func secret(s string) config.Secret { return config.NewSecret(s) }

func newTester(t *testing.T) *tester {
	t.Helper()
	s, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	x := &tester{t: t, store: s, waiting: &waitingStore{Store: s}, clock: &clock{time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}}
	x.Manager = newManager(x.waiting, Options{}, x.clock.now, func(password, salt []byte, p params) []byte {
		x.derived.Add(1)
		x.lastParams.Store(&p)
		x.lastSize.Store(int64(len(password)))
		sum := sha256.Sum256(fmt.Appendf(nil, "%s %x %v", password, salt, p))
		return sum[:]
	})
	t.Cleanup(func() {
		x.Close()
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	return x
}

func must[T any](t *testing.T) func(v T, err error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func wantError(t *testing.T, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("got error %v, want %v", err, want)
	}
}

func wantField(t *testing.T, err error, name string, want error) {
	t.Helper()
	var e *FieldError
	if !errors.As(err, &e) || e.Field != name || !errors.Is(e, want) {
		t.Fatalf("got error %v, want %s: %v", err, name, want)
	}
}

// addZone creates a zone with what every zone needs.
func (x *tester) addZone(zones ...dns.Name) {
	x.t.Helper()
	for _, zone := range zones {
		item := func(k store.Key, v store.Value) store.EditItem { return store.EditItem{Key: k, Value: v} }
		record := func(typ dns.Type, text string) store.EditItem {
			data := must[[]byte](x.t)(dns.ParseData(typ, text, zone))
			set := must[dns.RRset](x.t)(dns.NewRRset(zone, typ, 300, [][]byte{data}))
			return item(store.RRsetKey(zone, zone, typ), store.Value{RRset: &set})
		}
		must[store.Result](x.t)(x.store.Commit(x.t.Context(), x.Operator().Edit(
			item(store.ZoneKey(zone), store.Value{Data: json.RawMessage(`{}`)}),
			record(dns.TypeSOA, "ns.example.net. admin.example.net. 1 3600 600 86400 300"),
			record(dns.TypeNS, "ns.example.net."))))
	}
}

func (x *tester) deleteZone(zone dns.Name) {
	x.t.Helper()
	item := must[store.Item](x.t)(x.store.Item(x.t.Context(), store.ZoneKey(zone)))
	must[store.Result](x.t)(x.store.Commit(x.t.Context(), x.Operator().Edit(store.EditItem{Key: item.Key, Base: item.Version})))
}

// addAccount creates an account whose password is testPassword, and does not have to be changed.
func (x *tester) addAccount(name string, administrator bool) {
	x.t.Helper()
	ctx := x.t.Context()
	must[Account](x.t)(x.CreateAccount(ctx, x.Operator(), NewAccount{Name: name, Administrator: administrator, Password: secret(testPassword + "!")}))
	s := must[Session](x.t)(x.Login(ctx, name, secret(testPassword+"!"), someone))
	must[Account](x.t)(x.ChangePassword(ctx, s.Value, someone, secret(testPassword+"!"), secret(testPassword)))
	x.EndSession(s.Value)
}

func (x *tester) login(name string) config.Secret {
	x.t.Helper()
	return must[Session](x.t)(x.Login(x.t.Context(), name, secret(testPassword), someone)).Value
}

func (x *tester) caller(value config.Secret) *Caller {
	x.t.Helper()
	return must[*Caller](x.t)(x.Session(x.t.Context(), value))
}

// permit gives an account a role in a zone, or takes it with "".
func (x *tester) permit(name string, zone dns.Name, role Role) {
	x.t.Helper()
	var base store.Version
	for _, p := range must[[]Permission](x.t)(x.Permissions(x.t.Context(), x.Operator(), name)) {
		if p.Zone == zone {
			base = p.Version
		}
	}
	if role != "" {
		must[Permission](x.t)(x.SetPermission(x.t.Context(), x.Operator(), name, zone, role, base))
	} else if err := x.DeletePermission(x.t.Context(), x.Operator(), name, zone, base); err != nil {
		x.t.Fatal(err)
	}
}

func (x *tester) token(name string, n NewToken) (*Caller, Token, config.Secret) {
	x.t.Helper()
	t, value, err := x.CreateToken(x.t.Context(), x.caller(x.login(name)), n)
	if err != nil {
		x.t.Fatal(err)
	}
	return must[*Caller](x.t)(x.Token(x.t.Context(), value, store.SourceAPI)), t, value
}

func (x *tester) update(name string, change AccountChange) (Account, error) {
	x.t.Helper()
	a := must[Account](x.t)(x.Account(x.t.Context(), x.Operator(), name))
	return x.UpdateAccount(x.t.Context(), x.Operator(), name, a.Version, change)
}

// send gives to the store of another server all the batches made here that it does not have.
func (x *tester) send(to *tester) {
	x.t.Helper()
	ctx := context.Background()
	have := must[map[store.ServerID]uint64](x.t)(to.store.Received(ctx))
	id := x.store.ServerID()
	for _, b := range must[[]store.Batch](x.t)(x.store.Batches(ctx, id, have[id], 0)) {
		must[store.Result](x.t)(to.store.Apply(ctx, b))
	}
}

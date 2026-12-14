// Package api is the HTTP API (specs/009), whose contract is openapi.yaml, at the root of the
// repository.
//
// routes has a line for each operation that this version has, with who may use it. The base does, for all of
// them and in this order, everything that comes before the operation itself: see API.serve. A handler gets a
// request that is allowed, and returns a reply or an error, which problemOf turns into an answer.
package api

import (
	"context"
	_ "embed"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	ulog "github.com/patrickbrandao/udns-server/internal/log"
	"github.com/patrickbrandao/udns-server/internal/store"
)

// openapi.json is openapi.yaml in JSON: `make contract-write` writes it, and `make check` fails when it
// is not the same.
//
//go:embed openapi.json
var contractJSON []byte

// Contract returns the answer of GET /api/v1/openapi.json. It must not be changed.
func Contract() []byte { return contractJSON }

// Store is what this package uses of store.Store, besides what package auth does with it.
type Store interface {
	Item(ctx context.Context, k store.Key) (store.Item, error)
	Received(ctx context.Context) (map[store.ServerID]uint64, error)
	CountMissingPrivate(ctx context.Context) (items, reserved int, err error)
	ServerID() store.ServerID
	WritesStopped() error

	ZoneInfo(zone store.Key) (store.ZoneInfo, bool)
	ZoneInfos() []store.ZoneInfo
	SetDetails(ctx context.Context, zone store.Key, sets []store.SetID, size int) (details []store.SetDetails, read int, err error)
	Commit(ctx context.Context, e store.Edit) (store.Result, error)
	Preview(ctx context.Context, e store.Edit) (store.Result, error)
	History(ctx context.Context, q store.HistoryQuery) ([]store.HistoryBatch, error)
	Restore(ctx context.Context, r store.Restore) (store.Restoration, error)
	PreviewRestore(ctx context.Context, r store.Restore) (store.Restoration, error)
}

// Options of an API.
type Options struct {
	Store  Store
	Signer Signer
	Auth   *auth.Manager
	// Logger gets a record of each request, without its body (specs/014).
	Logger *ulog.Logger
	// Server is server.name.
	Server string
	// Started is when the server began.
	Started time.Time
	// Peers is how many other servers the configuration has (sync.peers).
	Peers int
	// SessionMax is auth.session_max: how long the cookie of a session lasts.
	SessionMax time.Duration
	// TrustedProxies is http.trusted_proxies.
	TrustedProxies []netip.Prefix
}

// API is the handler of the HTTP API. Its methods may be called concurrently.
type API struct {
	Options

	routes  []route
	proxies atomic.Pointer[[]netip.Prefix]
	rate    *rateLimiter
	// Bodies of who has signed in, and of who has not, are apart: the second cannot stop the first.
	bodies, anonymous budget
	// large has a place for each request that may hold a large part of a zone in memory: see API.hold.
	large chan struct{}
	// filled: the server has data. Once it does, it does not go back.
	filled atomic.Bool
	counts counts

	now func() time.Time // replaced by the tests
}

// New returns an API.
func New(o Options) *API {
	a := &API{Options: o, now: time.Now, bodies: budget{limit: 16 << 20}, anonymous: budget{limit: 4 << 20},
		large: make(chan struct{}, maxLarge)}
	a.rate = newRateLimiter(func() time.Time { return a.now() })
	a.routes = a.allRoutes()
	a.SetTrustedProxies(o.TrustedProxies)
	return a
}

// SetTrustedProxies replaces http.trusted_proxies.
func (a *API) SetTrustedProxies(proxies []netip.Prefix) { a.proxies.Store(&proxies) }

// IsProxy reports whether an address is of a proxy of the list.
func (a *API) IsProxy(address netip.Addr) bool { return contains(*a.proxies.Load(), address) }

// hasData reports whether the server has received or made any change. Without any, it has no accounts either,
// and waits for the first copy of the data of its group (specs/009, not_ready).
func (a *API) hasData(ctx context.Context) (bool, error) {
	if a.filled.Load() {
		return true, nil
	}
	received, err := a.Store.Received(ctx)
	if err != nil || len(received) == 0 {
		return false, err
	}
	a.filled.Store(true)
	return true, nil
}

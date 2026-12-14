package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/store"
)

// What docs/dns.md says of the memory that a large signed zone needs, with the server alone in a container of that size:
// scripts/check-validate.sh --memory. This program and the validators are in another one, with the same network, and take
// the steps of DNSSEC by the API, as an administrator.

const (
	memoryZone    = "8.b.d.0.1.0.0.2.ip6.arpa."
	memoryRecords = 50_000
	memoryTTL     = 5 // of everything, so that the waits are short
	// memoryLimit is for the signatures of it, some of which the server makes apart, with one processor.
	memoryLimit = 20 * time.Minute
	// The first administrator, and the password that it chooses: of a server without a network.
	memoryUser, memoryPassword = "memory", "only-for-a-test-of-size"
)

// What has to fit, of memoryCase.
const (
	fitsNothing = "nothing" // enabling DNSSEC is refused
	fitsOneKey  = "enable"  // a new key is refused
	fitsAll     = "roll"
)

// reverseZone returns a reverse zone of IPv6 with the PTR records of addresses that are spread at random, always the same:
// each has some twenty names above it that have no records.
func reverseZone(records int) (zone, error) {
	var s strings.Builder
	fmt.Fprintf(&s, "@ %d SOA ns1.example. admin.example. 1 7200 600 3600000 %[1]d\n@ %[1]d NS ns1.example.\n", memoryTTL)
	r := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: always the same numbers
	for i := range records {
		for range 24 {
			fmt.Fprintf(&s, "%x.", r.IntN(16))
		}
		fmt.Fprintf(&s, "%s %d PTR host-%d.example.\n", memoryZone, memoryTTL, i)
	}
	z := zone{name: memoryZone, text: s.String()}
	var err error
	z.lines, err = readZoneFile(z.text)
	return z, err
}

// memoryMake fills a data folder with the zone, without DNSSEC.
func memoryMake(ctx context.Context, dir string, records int) error {
	z, err := reverseZone(records)
	if err != nil {
		return err
	}
	ours := &ourServer{dir: dir}
	return ours.change(ctx, func(db *store.Store) error { return putZones(ctx, db, []zone{z}) })
}

// memoryCase is one size of memory and one kind of proof.
type memoryCase struct {
	ours             *ourServer
	api              string // its address over HTTP
	denial           store.Denial
	fits             string
	records, samples int
	out              io.Writer

	cookie string
}

// dnssecState is what the API says of DNSSEC in a zone, as far as it matters here.
type dnssecState struct {
	Version        string   `json:"version"`
	AllowedActions []string `json:"allowed_actions"`
	Keys           []any    `json:"keys"`
	// Code and Detail are of an error.
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// call asks the API for something. An error of the API is in the state, and not in err.
func (c *memoryCase) call(ctx context.Context, method, path, version string, body any) (*dnssecState, error) {
	var b []byte
	if body != nil {
		var err error
		if b, err = json.Marshal(body); err != nil {
			return nil, err
		}
	}
	// An action answers when it is written, and the machine may be very busy.
	ctx, cancel := context.WithTimeout(ctx, startLimit)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, method, "http://"+c.api+"/api/v1"+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("X-UDNS-Request", "web")
	r.Header.Set("Cookie", c.cookie)
	if version != "" {
		r.Header.Set("If-Match", `"`+version+`"`)
	}
	answer, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = answer.Body.Close() }()
	if set := answer.Header.Get("Set-Cookie"); set != "" {
		c.cookie, _, _ = strings.Cut(set, ";")
	}
	var s dnssecState
	if err := json.NewDecoder(answer.Body).Decode(&s); err != nil {
		return nil, fmt.Errorf("%s %s: %s: %w", method, path, answer.Status, err)
	}
	return &s, nil
}

// listens waits until the server, which has just been started, takes connections.
func (c *memoryCase) listens(ctx context.Context) error {
	var d net.Dialer
	for start := time.Now(); ; rest(ctx, 50*time.Millisecond) {
		conn, err := d.DialContext(ctx, "tcp", c.api)
		if err == nil {
			return conn.Close()
		}
		if ctx.Err() != nil || time.Since(start) > startLimit {
			return fmt.Errorf("the API does not answer after %v: %w", startLimit, err)
		}
	}
}

// signIn opens a session of the first administrator, who has to change the password.
func (c *memoryCase) signIn(ctx context.Context, first string) error {
	for _, r := range []struct {
		method, path string
		body         map[string]string
	}{
		{http.MethodPost, "/session", map[string]string{"username": memoryUser, "password": first}},
		{http.MethodPut, "/me/password", map[string]string{"current_password": first, "new_password": memoryPassword}},
	} {
		s, err := c.call(ctx, r.method, r.path, "", r.body)
		if err == nil && s.Code != "" {
			err = fmt.Errorf("%s %s: %s: %s", r.method, r.path, s.Code, s.Detail)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// act takes a step, when it is allowed, which may be after a wait. want is the code of the error that has to come, or nothing.
func (c *memoryCase) act(ctx context.Context, action, want string, body any) error {
	path := "/zones/" + strings.TrimSuffix(memoryZone, ".") + "/dnssec"
	var s *dnssecState
	for start := time.Now(); s == nil || !slices.Contains(s.AllowedActions, action); rest(ctx, 200*time.Millisecond) {
		var err error
		if s, err = c.call(ctx, http.MethodGet, path, "", nil); err != nil {
			return err
		}
		if s.Code != "" || time.Since(start) > lifeLimit {
			return fmt.Errorf("%s is not allowed: %+v", action, s)
		}
	}
	s, err := c.call(ctx, http.MethodPost, path+"/"+action, s.Version, body)
	if err != nil {
		return err
	}
	if s.Code != want {
		return fmt.Errorf("%s: %q, and not %q: %s", action, s.Code, want, s.Detail)
	}
	_, _ = fmt.Fprintf(c.out, "validate: %s: %s\n", action, strings.TrimSpace(cmp.Or(s.Code, "done")+" "+s.Detail))
	return nil
}

// check takes the steps that fit, and the one that does not, and checks the answers after each.
func (c *memoryCase) check(ctx context.Context, first string) error {
	if err := c.listens(ctx); err != nil {
		return err
	}
	if err := c.signIn(ctx, first); err != nil {
		return err
	}
	const refused = "not_enough_memory"
	denial := map[string]string{"denial": string(c.denial)}
	if c.fits == fitsNothing {
		if err := c.act(ctx, "enable", refused, denial); err != nil {
			return err
		}
		return c.unsigned(ctx)
	}
	if err := c.act(ctx, "enable", "", denial); err != nil {
		return err
	}
	if err := c.signed(ctx, 1); err != nil {
		return err
	}
	if err := c.act(ctx, "confirm-ds", "", map[string]int{}); err != nil {
		return err
	}
	if c.fits == fitsOneKey {
		if err := c.act(ctx, "roll-key", refused, map[string]int{}); err != nil {
			return err
		}
		return c.signed(ctx, 1)
	}
	if err := c.act(ctx, "roll-key", "", map[string]int{}); err != nil {
		return err
	}
	return c.signed(ctx, 2)
}

// unsigned checks that the zone goes on as it was.
func (c *memoryCase) unsigned(ctx context.Context) error {
	name, err := packName(memoryZone)
	if err != nil {
		return err
	}
	q := newClient(c.ours.address)
	defer q.close()
	m, err := q.query(ctx, "udp", 1, name, typeSOA)
	if err == nil && (m.rcode != noError || len(m.sections[answer]) != 1) {
		err = fmt.Errorf("the zone does not go on as it was:\n%s", m)
	}
	return err
}

// signed waits until the answers have the zone signed with all its keys, and gives some of them to delv.
func (c *memoryCase) signed(ctx context.Context, keys int) error {
	start := time.Now()
	var ds [][]byte
	for ; len(ds) != keys; rest(ctx, 200*time.Millisecond) {
		var err error
		if ds, err = trust(ctx, c.ours.address, memoryZone); time.Since(start) > memoryLimit || ctx.Err() != nil {
			return fmt.Errorf("%d keys in the answers, and not %d, after %v: %w", len(ds), keys, memoryLimit, err)
		}
	}
	if err := c.ours.waitMetric(ctx, `udns_dnssec_zones{state="signed"}`, 1, memoryLimit); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.out, "validate: signed with %d keys after %v\n", keys, time.Since(start).Round(time.Second))
	z, err := reverseZone(c.records)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "memory-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	var wrong error
	asked := 0
	for i := 2; i < len(z.lines); i += len(z.lines) / c.samples {
		owner := z.lines[i].owner
		for _, p := range []proofCase{
			{zone: memoryZone, names: owner, typ: typePTR, records: true},
			{zone: memoryZone, names: owner, typ: typeTXT},
			{zone: memoryZone, names: "0." + owner, typ: typePTR, rcode: nxDomain},
			{zone: memoryZone, names: owner[16:], typ: typePTR}, // it has only names below it
		} {
			names, err := p.all()
			if err != nil {
				return err
			}
			said, err := delv(ctx, dir, c.ours.address, anchor{memoryZone, ds}, "udp", names[0], p.typ)
			if err != nil {
				return err
			}
			asked++
			if err := p.judgeDelv(said); err != nil {
				wrong = errors.Join(wrong, fmt.Errorf("%s: %w\n%s", p.names, err, indent(said)))
			}
		}
	}
	_, _ = fmt.Fprintf(c.out, "validate: delv was asked %d times\n", asked)
	return wrong
}

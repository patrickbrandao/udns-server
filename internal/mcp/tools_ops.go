package mcp

import (
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/patrickbrandao/udns-server/internal/auth"
	"github.com/patrickbrandao/udns-server/internal/dns"
	"github.com/patrickbrandao/udns-server/internal/dnssec"
	"github.com/patrickbrandao/udns-server/internal/server"
	"github.com/patrickbrandao/udns-server/internal/store"
)

const (
	maxServerAddresses = 20
	maxWarnings        = 100
)

type dnssecView struct {
	State      string     `json:"state"`
	Denial     *string    `json:"denial"`
	NextDenial *string    `json:"next_denial"`
	NextStep   *string    `json:"next_step"`
	WaitUntil  *time.Time `json:"wait_until"`
	Actions    []string   `json:"allowed_actions"`
	Keys       []keyView  `json:"keys"`
	DS         []dsView   `json:"ds"`
	Warnings   []finding  `json:"warnings"`
	Version    string     `json:"version"`
}

// keyView exposes only public key fields; private keys are never exposed (specs/012, specs/020).
type keyView struct {
	ID            string    `json:"id"`
	Tag           uint16    `json:"key_tag"`
	Algorithm     uint8     `json:"algorithm,omitempty"`
	KeyBits       int       `json:"key_bits,omitempty"`
	State         string    `json:"state"`
	PrivateStatus string    `json:"private_status"`
	Created       time.Time `json:"created_at"`
	DNSKEY        string    `json:"dnskey"`
}

func dnssecPrivateStatus(missing, lost bool) string {
	switch {
	case lost:
		return "lost"
	case missing:
		return "missing"
	default:
		return "present"
	}
}

func dnssecDSState(state store.DSState) string {
	switch state {
	case store.DSPublished:
		return "published"
	case store.DSRemoved:
		return "removed"
	default:
		return "unpublished"
	}
}

type dsView struct {
	Tag        uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
	Use        string `json:"use"`
	Record     string `json:"record"`
}

type warning struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type serverView struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	Self            bool       `json:"self"`
	State           *string    `json:"state"`
	Addresses       []string   `json:"addresses"`
	Software        string     `json:"software"`
	Connected       bool       `json:"connected"`
	Since           time.Time  `json:"since"`
	LastConfirmedAt *time.Time `json:"last_confirmed_at"`
	PendingBatches  uint64     `json:"pending_batches"`
	LagMS           *uint64    `json:"lag_ms"`
	Warnings        []warning  `json:"warnings"`
	Version         string     `json:"version"`
}

var reverseIPv6 = func() dns.Name {
	n, err := dns.ParseName("ip6.arpa")
	if err != nil {
		panic(err)
	}
	return n
}()

var knownWarningCodes = map[string]bool{
	"clock_skew":              true,
	"incompatible_version":    true,
	"duplicate_identity":      true,
	"snapshot_failed":         true,
	"writes_stopped":          true,
	"no_administrator":        true,
	"certificate_not_renewed": true,
	"backup_disabled":         true,
	"backup_failed":           true,
	"geoip_unavailable":       true,
}

func textOrNull[T ~string](v T) *string {
	if v == "" {
		return nil
	}
	text := string(v)
	return &text
}

func wholeSecond(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.Add(time.Second - 1).UTC().Truncate(time.Second)
	return &t
}

func notSignedText(err error) string {
	switch {
	case errors.Is(err, store.ErrSigningApart):
		return "The zone is being signed: the answers have all of it when that ends."
	case errors.Is(err, server.ErrNoMemory):
		return "The signatures of the zone do not fit in the memory of this server, and the answers may not have the last changes. " + memoryAdvice
	case errors.Is(err, dnssec.ErrZoneName):
		return "NSEC3 cannot sign a zone whose name exceeds 222 bytes, so the answers may not have the last changes. Use NSEC instead of NSEC3."
	}
	return "The zone could not be signed as it is now, and the answers may not have the last changes. The log of the server has the cause."
}

func dnssecWarnings(zone dns.Name, st *server.DNSSECStatus) []finding {
	out := []finding{}
	if st.Err != nil {
		detail := notSignedText(st.Err)
		if st.Answers == server.StateWithheld {
			detail += " Until then, this server answers SERVFAIL for the zone."
		}
		out = append(out, finding{Detail: detail})
	}
	can := func(a store.DNSSECAction) bool { return slices.Contains(st.Actions, a) }
	if st.DNSSEC.Denial != store.DenialNSEC && (can(store.EnableDNSSEC) || can(store.SetDenial)) && zone.IsSubdomainOf(reverseIPv6) {
		out = append(out, fieldFinding("denial", "In a zone of ip6.arpa, NSEC3 takes many times the memory of NSEC. Use NSEC: the names of such a "+
			"zone are easy to list in any case."))
	}
	if st.CappedTTL > 0 {
		out = append(out, finding{Detail: "Some records in this zone have a TTL above 4 days. With DNSSEC, they are served and signed with a TTL of 4 days, while the stored TTL stays as it is."})
	}
	if st.DNSSEC.State == store.DNSSECActive && len(st.DNSSEC.Keys) >= store.MaxDNSSECKeys {
		out = append(out, finding{Detail: sentence(store.ErrTooManyKeys)})
	}
	if st.PeerPublishedUnsupported {
		out = append(out, finding{Detail: "Another server in the group is running an older version that does not report published DNSKEY records. Algorithm rollover is paused until all servers are upgraded."})
	}
	return out
}

func viewDNSSEC(zone dns.Name, st *server.DNSSECStatus) *dnssecView {
	v := &dnssecView{
		State:      string(st.DNSSEC.State),
		Denial:     textOrNull(st.Denial),
		NextDenial: textOrNull(st.NextDenial),
		NextStep:   textOrNull(st.Step),
		WaitUntil:  wholeSecond(st.Until),
		Actions:    []string{},
		Keys:       []keyView{},
		DS:         []dsView{},
		Warnings:   dnssecWarnings(zone, st),
		Version:    st.DNSSEC.Version.String(),
	}
	for _, a := range st.Actions {
		v.Actions = append(v.Actions, string(a))
	}
	for _, k := range st.Keys {
		pub, err := dnssec.ParsePublicKey(k.DNSKEY)
		if err != nil {
			continue
		}
		v.Keys = append(v.Keys, keyView{
			ID:            k.ID,
			Tag:           k.Tag,
			Algorithm:     pub.Algorithm(),
			KeyBits:       pub.KeyBits(),
			State:         string(k.Role),
			PrivateStatus: dnssecPrivateStatus(k.PrivateMissing, k.PrivateLost),
			Created:       k.Created.UTC(),
			DNSKEY:        string(dns.AppendData(nil, dns.TypeDNSKEY, k.DNSKEY)),
		})
	}
	for _, ds := range st.DS {
		use := "current"
		if ds.New {
			use = "new"
		}
		v.DS = append(v.DS, dsView{
			Tag:        ds.Tag,
			Algorithm:  ds.Data[2],
			DigestType: ds.Data[3],
			Digest:     hex.EncodeToString(ds.Data[4:]),
			Use:        use,
			Record:     string(dns.AppendData(nil, dns.TypeDS, ds.Data)),
		})
	}
	return v
}

func (s *Server) toolGetDNSSEC(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	rawZone := f.text("zone", maxNameText)
	if err := f.done(); err != nil {
		return nil, err
	}
	zone, _, err := s.findZone(r, rawZone, auth.Viewer)
	if err != nil {
		return nil, err
	}
	if s.Signer == nil {
		return nil, newProblem("internal_error", "DNSSEC status is not available.")
	}
	st, err := s.Signer.Status(store.ZoneKey(zone))
	if err != nil {
		return nil, err
	}
	return viewDNSSEC(zone, &st), nil
}

func validSyncState(st SyncState) bool {
	switch st {
	case SyncWaiting, SyncSynchronized, SyncDelayed, SyncPartial, SyncIsolated:
		return true
	}
	return false
}

func syncWarnings(in []SyncWarning) []warning {
	out := make([]warning, 0, min(len(in), maxWarnings))
	for _, w := range in {
		if !knownWarningCodes[w.Code] {
			continue
		}
		out = append(out, warning(w))
		if len(out) == maxWarnings {
			break
		}
	}
	return out
}

func copyAddresses(in []string) []string {
	n := min(len(in), maxServerAddresses)
	out := make([]string, n)
	copy(out, in[:n])
	return out
}

func (s *Server) fallbackSyncState() SyncState {
	if s.Peers > 0 {
		return SyncIsolated
	}
	return SyncSynchronized
}

func (s *Server) syncSnapshot() (*SyncStatus, map[string]SyncPeer) {
	if s.Sync == nil {
		return nil, nil
	}
	st := s.Sync.SyncStatus()
	peers := s.Sync.SyncPeers()
	byID := make(map[string]SyncPeer, len(peers))
	for _, p := range peers {
		byID[p.ID] = p
	}
	return &st, byID
}

func (s *Server) viewServer(item store.Item, selfID string, selfStatus *SyncStatus, live *SyncPeer) serverView {
	var data ServerData
	_ = json.Unmarshal(item.Value.Data, &data)

	self := item.Key.ID == selfID
	name := data.Name
	if self && name == "" {
		name = s.Server
	}
	addresses := copyAddresses(data.Addresses)
	software := data.Software
	since := instantOf(item.Version)
	if since.IsZero() {
		since = s.Started.UTC().Truncate(time.Millisecond)
	}

	v := serverView{
		ID:        item.Key.ID,
		Name:      name,
		Self:      self,
		Addresses: addresses,
		Software:  software,
		Since:     since,
		Warnings:  []warning{},
		Version:   item.Version.String(),
	}

	switch {
	case live != nil:
		if len(live.Addresses) > 0 {
			v.Addresses = copyAddresses(live.Addresses)
		}
		if live.Software != "" {
			v.Software = live.Software
		}
		if validSyncState(live.State) {
			st := string(live.State)
			v.State = &st
		} else if self && selfStatus != nil && validSyncState(selfStatus.State) {
			st := string(selfStatus.State)
			v.State = &st
		}
		v.Connected = live.Connected
		if !live.Since.IsZero() {
			v.Since = live.Since.UTC().Truncate(time.Millisecond)
		}
		v.LastConfirmedAt = instantOrNull(live.LastConfirmedAt)
		v.PendingBatches = live.PendingBatches
		if live.LagMS != nil {
			lag := *live.LagMS
			v.LagMS = &lag
		}
		v.Warnings = syncWarnings(live.Warnings)
	case self:
		v.Connected = true
		v.Since = s.Started.UTC().Truncate(time.Millisecond)
		state := s.fallbackSyncState()
		if selfStatus != nil {
			if validSyncState(selfStatus.State) {
				state = selfStatus.State
			}
			if !selfStatus.Since.IsZero() {
				v.Since = selfStatus.Since.UTC().Truncate(time.Millisecond)
			}
			v.PendingBatches = selfStatus.PendingBatches
			v.Warnings = syncWarnings(selfStatus.Warnings)
		}
		st := string(state)
		v.State = &st
	}
	return v
}

func serverSortKey(sv serverView) string { return sv.Name + "\x00" + sv.ID }

func (s *Server) toolGetServers(r *request, args jsontext.Value) (any, error) {
	f, err := readForm(args)
	if err != nil {
		return nil, err
	}
	cursorStr, _ := f.optionalText("cursor", 1024)
	limit := f.optionalIntRange("limit", 1, maxPage, defaultPage)
	if err := f.done(); err != nil {
		return nil, err
	}

	mark := listMark("get_servers")
	last, err := decodeCursor(mark, cursorStr)
	if err != nil {
		return nil, err
	}

	items, err := s.Store.Items(r, store.Query{Kind: store.KindServer})
	if err != nil {
		return nil, err
	}
	selfID := s.Store.ServerID().String()
	selfStatus, peers := s.syncSnapshot()
	servers := make([]serverView, 0, len(items))
	for _, item := range items {
		var live *SyncPeer
		if p, ok := peers[item.Key.ID]; ok {
			live = &p
		}
		servers = append(servers, s.viewServer(item, selfID, selfStatus, live))
	}
	slices.SortFunc(servers, func(x, y serverView) int {
		return strings.Compare(serverSortKey(x), serverSortKey(y))
	})
	return listPage(servers, limit, mark, last, serverSortKey, func(sv serverView) any { return sv })
}

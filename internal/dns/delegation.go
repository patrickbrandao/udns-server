package dns

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	// MaxDelegationHops is the hard upper bound on delegation/CNAME hops in iterative mode
	// (specs/025 §4).
	MaxDelegationHops = 16
	// DefaultDelegationTimeout is the default total timeout per CheckDelegation/LookupTXT call.
	DefaultDelegationTimeout = 10 * time.Second
	// DefaultDelegationMaxQueries is the default maximum outbound DNS queries per call.
	DefaultDelegationMaxQueries = 48
	// maxDelegationQueriesCap is the hard cap on outbound queries per call.
	maxDelegationQueriesCap = 96
	// defaultPerQueryTimeout is the default timeout for a single UDP/TCP exchange.
	defaultPerQueryTimeout = 2 * time.Second
	// delegationEDNSUDPSize is the EDNS(0) UDP payload size advertised on outbound queries
	// (DNS Flag Day 2020 recommendation, specs/025 §4).
	delegationEDNSUDPSize = 1232
	// maxNSResolveDepth bounds recursive out-of-bailiwick NS address resolution depth.
	maxNSResolveDepth = 4
	// maxNSResolveTargets bounds how many out-of-bailiwick NS names are resolved per referral.
	maxNSResolveTargets = 3
	// maxServersPerHop bounds how many server IPs are tried at a single delegation level.
	maxServersPerHop = 6
)

// Delegation checker sentinel errors.
var (
	ErrDelegationDisabled    = errors.New("dns: delegation checker is disabled")
	ErrInvalidDelegationMode = errors.New("dns: invalid delegation mode")
	ErrNoResolvers           = errors.New("dns: resolvers mode requires at least one resolver")
	ErrMaxHops               = errors.New("dns: delegation exceeded maximum hops")
	ErrMaxQueries            = errors.New("dns: delegation exceeded maximum outbound queries")
	ErrDelegationLoop        = errors.New("dns: delegation or CNAME loop detected")
	ErrServFail              = errors.New("dns: authoritative or upstream SERVFAIL")
	ErrNoReachableNS         = errors.New("dns: no reachable authoritative name servers")
)

// DelegationMode selects how ACME pre-flight delegation and TXT propagation checks run.
type DelegationMode string

const (
	// DelegationModeIterative walks the DNS hierarchy from root hints directly (default).
	DelegationModeIterative DelegationMode = "iterative"
	// DelegationModeResolvers queries configured recursive resolvers with consensus.
	DelegationModeResolvers DelegationMode = "resolvers"
	// DelegationModeDisabled skips external checks (for private/internal CAs).
	DelegationModeDisabled DelegationMode = "disabled"
)

// ParseDelegationMode validates and normalizes a delegation mode string.
// An empty string defaults to DelegationModeIterative.
func ParseDelegationMode(s string) (DelegationMode, error) {
	switch DelegationMode(strings.ToLower(strings.TrimSpace(s))) {
	case "", DelegationModeIterative:
		return DelegationModeIterative, nil
	case DelegationModeResolvers:
		return DelegationModeResolvers, nil
	case DelegationModeDisabled:
		return DelegationModeDisabled, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrInvalidDelegationMode, s)
	}
}

// ExchangeFunc sends a raw DNS wire query to serverAddr ("ip:port" or "[ipv6]:port") over
// UDP (useTCP=false) or TCP (useTCP=true) and returns the raw DNS wire response.
type ExchangeFunc func(ctx context.Context, serverAddr string, query []byte, useTCP bool) ([]byte, error)

// DelegationConfig configures a DelegationChecker.
type DelegationConfig struct {
	// Mode selects iterative (default), resolvers, or disabled.
	Mode DelegationMode
	// RootHints optionally overrides embedded IANA root hints in iterative mode.
	RootHints []RootHint
	// RootHintsFile optionally loads root hints from a named.root file when RootHints is empty.
	RootHintsFile string
	// Resolvers lists recursive resolver addresses ("ip:port" or bare IP defaulting to port 53)
	// used in resolvers mode.
	Resolvers []string
	// Timeout is the total timeout per CheckDelegation/LookupTXT call (default 10s).
	Timeout time.Duration
	// PerQueryTimeout is the timeout for a single UDP/TCP exchange (default 2s).
	PerQueryTimeout time.Duration
	// MaxHops limits delegation/CNAME hops in iterative mode (default 16, hard cap 16).
	MaxHops int
	// MaxQueries limits total outbound queries per call (default 48, hard cap 96).
	MaxQueries int
	// MinConsensus sets the minimum agreeing resolvers in resolvers mode (default majority).
	MinConsensus int
	// Exchange optionally injects a custom transport for deterministic offline testing.
	Exchange ExchangeFunc
}

// DelegationResult describes the outcome of CheckDelegation.
type DelegationResult struct {
	Zone      Name
	Mode      DelegationMode
	Delegated bool
	FoundNS   []Name
	MatchedNS []Name
	MissingNS []Name
	SOASerial uint32
	HasSOA    bool
	Hops      int
	Queries   int
	Reason    string
}

// DelegationChecker is a strictly outbound internal DNS client used for ACME delegation
// and TXT propagation pre-checks. It never listens on any port or serves external clients.
type DelegationChecker struct {
	mode            DelegationMode
	rootAddrs       []netip.Addr
	resolvers       []string
	timeout         time.Duration
	perQueryTimeout time.Duration
	maxHops         int
	maxQueries      int
	minConsensus    int
	exchange        ExchangeFunc
}

// NewDelegationChecker validates cfg and constructs a DelegationChecker.
func NewDelegationChecker(cfg DelegationConfig) (*DelegationChecker, error) {
	mode, err := ParseDelegationMode(string(cfg.Mode))
	if err != nil {
		return nil, err
	}

	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultDelegationTimeout
	}
	perQuery := cfg.PerQueryTimeout
	if perQuery <= 0 {
		perQuery = defaultPerQueryTimeout
	}
	if perQuery > timeout {
		perQuery = timeout
	}

	maxHops := cfg.MaxHops
	if maxHops <= 0 || maxHops > MaxDelegationHops {
		maxHops = MaxDelegationHops
	}

	maxQueries := cfg.MaxQueries
	if maxQueries <= 0 {
		maxQueries = DefaultDelegationMaxQueries
	}
	if maxQueries > maxDelegationQueriesCap {
		maxQueries = maxDelegationQueriesCap
	}

	ex := cfg.Exchange
	if ex == nil {
		ex = defaultExchange
	}

	c := &DelegationChecker{
		mode:            mode,
		timeout:         timeout,
		perQueryTimeout: perQuery,
		maxHops:         maxHops,
		maxQueries:      maxQueries,
		exchange:        ex,
	}

	switch mode {
	case DelegationModeIterative:
		hints := cfg.RootHints
		if len(hints) == 0 && strings.TrimSpace(cfg.RootHintsFile) != "" {
			hints, err = ParseRootHintsFile(cfg.RootHintsFile)
			if err != nil {
				return nil, err
			}
		}
		if len(hints) == 0 {
			hints = DefaultRootHints()
		}
		c.rootAddrs = flattenRootHintAddrs(hints)
		if len(c.rootAddrs) == 0 {
			return nil, ErrNoRootHints
		}
	case DelegationModeResolvers:
		if len(cfg.Resolvers) == 0 {
			return nil, ErrNoResolvers
		}
		normalized := make([]string, 0, len(cfg.Resolvers))
		for _, raw := range cfg.Resolvers {
			addr, err := normalizeResolverAddr(raw)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(normalized, addr) {
				normalized = append(normalized, addr)
			}
		}
		c.resolvers = normalized
		minCons := cfg.MinConsensus
		if minCons <= 0 {
			minCons = len(normalized)/2 + 1
		}
		if minCons > len(normalized) {
			minCons = len(normalized)
		}
		c.minConsensus = minCons
	case DelegationModeDisabled:
		// No external endpoints required.
	}

	return c, nil
}

// Mode returns the effective DelegationMode of this checker.
func (c *DelegationChecker) Mode() DelegationMode { return c.mode }

// CheckDelegation verifies that the public DNS delegation chain reaches the expected
// authoritative NS records for zone (or retrieves a valid authoritative SOA without SERVFAIL
// when expectedNS is empty).
func (c *DelegationChecker) CheckDelegation(ctx context.Context, zone Name, expectedNS []Name) (DelegationResult, error) {
	res := DelegationResult{
		Zone: zone.Lower(),
		Mode: c.mode,
	}
	if c.mode == DelegationModeDisabled {
		res.Delegated = true
		res.Reason = "delegation check disabled"
		return res, nil
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	expected := normalizeUniqueNames(expectedNS)
	switch c.mode {
	case DelegationModeIterative:
		return c.checkDelegationIterative(ctx, zone.Lower(), expected)
	case DelegationModeResolvers:
		return c.checkDelegationResolvers(ctx, zone.Lower(), expected)
	default:
		return res, ErrInvalidDelegationMode
	}
}

// LookupTXT queries TXT records for fqdn (e.g. _acme-challenge.<domain>) using the configured
// mode (iterative or resolvers) to confirm propagation before signaling an ACME challenge.
func (c *DelegationChecker) LookupTXT(ctx context.Context, fqdn Name) ([]string, error) {
	if c.mode == DelegationModeDisabled {
		return nil, ErrDelegationDisabled
	}

	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	switch c.mode {
	case DelegationModeIterative:
		return c.lookupTXTIterative(ctx, fqdn.Lower())
	case DelegationModeResolvers:
		return c.lookupTXTResolvers(ctx, fqdn.Lower())
	default:
		return nil, ErrInvalidDelegationMode
	}
}

type walkState struct {
	queries     int
	hops        int
	resolvingNS map[string]bool
}

type iterativeOutcome struct {
	msg        Message
	finalQName Name
	rcode      RCode
}

func (c *DelegationChecker) checkDelegationIterative(ctx context.Context, zone Name, expected []Name) (DelegationResult, error) {
	res := DelegationResult{
		Zone: zone,
		Mode: DelegationModeIterative,
	}
	state := &walkState{resolvingNS: make(map[string]bool)}

	qtype := TypeNS
	if len(expected) == 0 {
		qtype = TypeSOA
	}

	out, err := c.resolveIterative(ctx, state, zone, qtype, 0)
	res.Hops = state.hops
	res.Queries = state.queries
	if err != nil {
		res.Reason = err.Error()
		return res, err
	}

	if out.rcode == RCodeNXDomain {
		res.Reason = fmt.Sprintf("zone %s returned NXDOMAIN", zone)
		return res, nil
	}

	if len(expected) == 0 {
		if !out.msg.Header.Authoritative {
			res.Reason = fmt.Sprintf("non-authoritative SOA response for %s", zone)
			return res, nil
		}
		soa, ok := extractFirstSOA(&out.msg, out.finalQName)
		if !ok {
			res.Reason = fmt.Sprintf("no authoritative SOA record found for %s", zone)
			return res, nil
		}
		res.HasSOA = true
		res.SOASerial = soa.Serial
		res.Delegated = true
		res.Reason = fmt.Sprintf("authoritative SOA reached (serial %d)", soa.Serial)
		return res, nil
	}

	if !out.msg.Header.Authoritative {
		res.Reason = fmt.Sprintf("non-authoritative NS response for %s", zone)
		return res, nil
	}

	found := extractNSNames(&out.msg, SectionAnswer, out.finalQName)
	if len(found) == 0 {
		found = extractNSNames(&out.msg, SectionAuthority, out.finalQName)
	}
	res.FoundNS = found
	res.MatchedNS, res.MissingNS = matchExpectedNS(found, expected)
	if len(res.MissingNS) == 0 && len(res.MatchedNS) > 0 {
		res.Delegated = true
		res.Reason = fmt.Sprintf("all %d expected NS reached", len(res.MatchedNS))
		return res, nil
	}
	res.Reason = formatMissingNSReason(res.FoundNS, res.MissingNS)
	return res, nil
}

func (c *DelegationChecker) lookupTXTIterative(ctx context.Context, fqdn Name) ([]string, error) {
	state := &walkState{resolvingNS: make(map[string]bool)}
	out, err := c.resolveIterative(ctx, state, fqdn, TypeTXT, 0)
	if err != nil {
		return nil, err
	}
	if out.rcode == RCodeNXDomain {
		return nil, nil
	}
	return extractTXTRecords(&out.msg, out.finalQName)
}

func (c *DelegationChecker) checkDelegationResolvers(ctx context.Context, zone Name, expected []Name) (DelegationResult, error) {
	res := DelegationResult{
		Zone: zone,
		Mode: DelegationModeResolvers,
	}

	qtype := TypeNS
	if len(expected) == 0 {
		qtype = TypeSOA
	}

	agreed := 0
	servFails := 0
	nsCounts := make(map[string]int, len(expected))
	var (
		allFound   []Name
		lastSerial uint32
		hasSOA     bool
		failures   []string
	)

	for _, resolver := range c.resolvers {
		res.Queries++
		msg, err := c.exchangeQuery(ctx, resolver, zone, qtype, true)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", resolver, err))
			continue
		}
		if msg.Header.RCode == RCodeServFail {
			servFails++
			failures = append(failures, fmt.Sprintf("%s: SERVFAIL", resolver))
			continue
		}
		if msg.Header.RCode != RCodeNoError {
			failures = append(failures, fmt.Sprintf("%s: %s", resolver, msg.Header.RCode))
			continue
		}

		if len(expected) == 0 {
			soa, ok := extractFirstSOA(&msg, zone)
			if !ok {
				failures = append(failures, fmt.Sprintf("%s: missing SOA", resolver))
				continue
			}
			agreed++
			hasSOA = true
			lastSerial = soa.Serial
			continue
		}

		found := extractNSNames(&msg, SectionAnswer, zone)
		allFound = mergeUniqueNames(allFound, found)
		matched, missing := matchExpectedNS(found, expected)
		for _, m := range matched {
			nsCounts[m.Lower().wire]++
		}
		if len(missing) == 0 && len(matched) > 0 {
			agreed++
		} else {
			failures = append(failures, fmt.Sprintf("%s: %s", resolver, formatMissingNSReason(found, missing)))
		}
	}

	res.FoundNS = allFound
	res.HasSOA = hasSOA
	res.SOASerial = lastSerial
	if len(expected) > 0 {
		for _, exp := range expected {
			if nsCounts[exp.Lower().wire] >= c.minConsensus {
				res.MatchedNS = append(res.MatchedNS, exp)
			} else {
				res.MissingNS = append(res.MissingNS, exp)
			}
		}
		// If consensus on the complete expected NS set failed even though each individual NS
		// appeared on >= minConsensus different resolvers, mark every NS missing from any
		// resolver so Delegated=false never reports an empty MissingNS.
		if agreed < c.minConsensus && len(res.MissingNS) == 0 {
			res.MatchedNS = nil
			for _, exp := range expected {
				if nsCounts[exp.Lower().wire] == len(c.resolvers) {
					res.MatchedNS = append(res.MatchedNS, exp)
				} else {
					res.MissingNS = append(res.MissingNS, exp)
				}
			}
		}
	}

	if agreed >= c.minConsensus {
		res.Delegated = true
		res.Reason = fmt.Sprintf("resolver consensus met (%d/%d agreed)", agreed, len(c.resolvers))
		return res, nil
	}

	reason := fmt.Sprintf("resolver consensus not met (%d/%d agreed, need %d)", agreed, len(c.resolvers), c.minConsensus)
	if len(failures) > 0 {
		reason += ": " + strings.Join(failures, "; ")
	}
	res.Reason = reason
	if servFails > 0 && agreed == 0 {
		return res, fmt.Errorf("%w: %s", ErrServFail, reason)
	}
	return res, nil
}

func (c *DelegationChecker) lookupTXTResolvers(ctx context.Context, fqdn Name) ([]string, error) {
	validResponses := 0
	servFails := 0
	txtCounts := make(map[string]int)
	var (
		txtOrder []string
		failures []string
	)

	for _, resolver := range c.resolvers {
		msg, err := c.exchangeQuery(ctx, resolver, fqdn, TypeTXT, true)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", resolver, err))
			continue
		}
		if msg.Header.RCode == RCodeServFail {
			servFails++
			failures = append(failures, fmt.Sprintf("%s: SERVFAIL", resolver))
			continue
		}
		if msg.Header.RCode == RCodeNXDomain {
			validResponses++
			continue
		}
		if msg.Header.RCode != RCodeNoError {
			failures = append(failures, fmt.Sprintf("%s: %s", resolver, msg.Header.RCode))
			continue
		}

		target, err := resolveInAnswerCNAME(&msg, fqdn)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", resolver, err))
			continue
		}
		vals, err := extractTXTRecords(&msg, target)
		if err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", resolver, err))
			continue
		}
		validResponses++
		seenInResp := make(map[string]bool, len(vals))
		for _, v := range vals {
			if seenInResp[v] {
				continue
			}
			seenInResp[v] = true
			if txtCounts[v] == 0 {
				txtOrder = append(txtOrder, v)
			}
			txtCounts[v]++
		}
	}

	if validResponses < c.minConsensus {
		msg := fmt.Sprintf("resolver consensus not met for TXT %s (%d/%d valid, need %d): %s",
			fqdn, validResponses, len(c.resolvers), c.minConsensus, strings.Join(failures, "; "))
		if servFails > 0 {
			return nil, fmt.Errorf("%w: %s", ErrServFail, msg)
		}
		return nil, errors.New(msg)
	}

	var result []string
	for _, v := range txtOrder {
		if txtCounts[v] >= c.minConsensus {
			result = append(result, v)
		}
	}
	return result, nil
}

type hopServers struct {
	addrs     []netip.Addr
	refZone   Name
	pendingNS []Name
	depth     int
}

// resolveIterative executes a bounded iterative DNS resolution starting from root hints.
func (c *DelegationChecker) resolveIterative(
	ctx context.Context,
	state *walkState,
	qname Name,
	qtype Type,
	depth int,
) (iterativeOutcome, error) {
	currentZone := Name{} // root "."
	hop := hopServers{addrs: c.rootAddrs, depth: depth}
	visitedZones := map[string]bool{currentZone.wire: true}
	seenCNAME := map[string]bool{qname.Lower().wire: true}
	localHops := 0

	for {
		if depth == 0 {
			if state.hops >= c.maxHops {
				return iterativeOutcome{}, fmt.Errorf("%w (%d)", ErrMaxHops, c.maxHops)
			}
			state.hops++
		} else {
			if localHops >= c.maxHops {
				return iterativeOutcome{}, fmt.Errorf("%w (%d)", ErrMaxHops, c.maxHops)
			}
			localHops++
		}

		msg, err := c.queryHop(ctx, state, hop, currentZone, qname, qtype)
		if err != nil {
			return iterativeOutcome{}, err
		}

		switch msg.Header.RCode {
		case RCodeNXDomain:
			return iterativeOutcome{msg: msg, finalQName: qname, rcode: RCodeNXDomain}, nil
		case RCodeNoError:
		default:
			return iterativeOutcome{}, fmt.Errorf("dns: unexpected rcode %s for %s %s", msg.Header.RCode, qname, qtype)
		}

		// Check whether Answer already satisfies the query directly.
		if hasAnswerType(&msg, qname, qtype) {
			return iterativeOutcome{msg: msg, finalQName: qname, rcode: RCodeNoError}, nil
		}

		// RFC 1034 §3.6.2 / RFC 2181 §10.1: a zone apex cannot be a CNAME.
		// Refuse to follow CNAME for NS/SOA delegation queries.
		if (qtype == TypeNS || qtype == TypeSOA) && hasAnswerType(&msg, qname, TypeCNAME) {
			return iterativeOutcome{}, fmt.Errorf("dns: refusing to follow CNAME at %s for %s query (zone apex cannot be a CNAME)", qname, qtype)
		}

		// Follow CNAME in Answer when qtype != TypeCNAME (e.g. _acme-challenge CNAME delegation).
		if qtype != TypeCNAME {
			if target, hasCNAME, loop := followAnswerCNAME(&msg, qname, currentZone, true, seenCNAME); loop {
				return iterativeOutcome{}, fmt.Errorf("%w: CNAME loop from %s", ErrDelegationLoop, qname)
			} else if hasCNAME {
				// Only trust an inline CNAME target answer when authoritative and in-bailiwick
				// for the current zone; otherwise restart iterative resolution from root.
				if msg.Header.Authoritative && target.IsSubdomainOf(currentZone) && hasAnswerType(&msg, target, qtype) {
					return iterativeOutcome{msg: msg, finalQName: target, rcode: RCodeNoError}, nil
				}
				// Restart iterative walk from root for the CNAME target, sharing hop/query budgets.
				qname = target.Lower()
				currentZone = Name{}
				hop = hopServers{addrs: c.rootAddrs, depth: depth}
				visitedZones = map[string]bool{currentZone.wire: true}
				continue
			}
		}

		// Check Authority section for a referral delegation.
		refZone, refNS, hasRef := extractReferral(&msg, qname)
		if hasRef {
			// A referral MUST strictly descend below currentZone.
			if !refZone.IsSubdomainOf(currentZone) || refZone.Equal(currentZone) {
				if msg.Header.Authoritative {
					// Authoritative server returned its own zone NS/SOA in Authority (NODATA).
					return iterativeOutcome{msg: msg, finalQName: qname, rcode: RCodeNoError}, nil
				}
				return iterativeOutcome{}, fmt.Errorf("%w: referral to %s did not descend from %s", ErrDelegationLoop, refZone, currentZone)
			}
			refKey := refZone.Lower().wire
			if visitedZones[refKey] {
				return iterativeOutcome{}, fmt.Errorf("%w: already visited zone %s", ErrDelegationLoop, refZone)
			}
			visitedZones[refKey] = true

			glue := extractBailiwickGlue(&msg, currentZone, refZone, refNS)
			var pending []Name
			if len(glue) == 0 {
				if depth >= maxNSResolveDepth {
					return iterativeOutcome{}, fmt.Errorf("%w: out-of-bailiwick NS resolution depth exceeded for %s", ErrDelegationLoop, refZone)
				}
				pending = refNS[:min(len(refNS), maxNSResolveTargets)]
			} else {
				pending = ungluedNSNames(&msg, currentZone, refZone, refNS)
			}
			currentZone = refZone.Lower()
			hop = hopServers{
				addrs:     glue,
				refZone:   currentZone,
				pendingNS: pending,
				depth:     depth,
			}
			continue
		}

		// Authoritative NODATA.
		return iterativeOutcome{msg: msg, finalQName: qname, rcode: RCodeNoError}, nil
	}
}

func (c *DelegationChecker) queryHop(
	ctx context.Context,
	state *walkState,
	hop hopServers,
	currentZone Name,
	qname Name,
	qtype Type,
) (Message, error) {
	tried := make(map[netip.Addr]bool)
	var (
		servFailCount    int
		lastErr          error
		nonAuthAnswer    Message
		hasNonAuthAnswer bool
	)

	trySet := func(servers []netip.Addr) (Message, bool, error) {
		msg, ok, sf, naMsg, hasNA, err := c.queryServerSet(ctx, state, servers, tried, currentZone, qname, qtype)
		servFailCount += sf
		if hasNA && !hasNonAuthAnswer {
			nonAuthAnswer = naMsg
			hasNonAuthAnswer = true
		}
		if ok {
			return msg, true, nil
		}
		if err != nil {
			if errors.Is(err, ErrMaxQueries) {
				return Message{}, false, err
			}
			lastErr = err
		}
		return Message{}, false, nil
	}

	if len(hop.addrs) > 0 {
		if msg, ok, err := trySet(hop.addrs); ok || err != nil {
			return msg, err
		}
	}

	if len(hop.pendingNS) > 0 && hop.depth < maxNSResolveDepth {
		for _, nsName := range hop.pendingNS {
			addrs, rerr := c.resolveNameserverAddrs(ctx, state, nsName, hop.depth+1)
			if errors.Is(rerr, ErrMaxQueries) {
				return Message{}, rerr
			}
			if len(addrs) == 0 {
				continue
			}
			if msg, ok, err := trySet(addrs); ok || err != nil {
				return msg, err
			}
		}
	}

	if hasNonAuthAnswer {
		return nonAuthAnswer, nil
	}
	if servFailCount > 0 {
		return Message{}, fmt.Errorf("%w: all queried servers failed for %s %s: %w", ErrServFail, qname, qtype, lastErr)
	}
	if lastErr != nil {
		return Message{}, lastErr
	}
	if len(hop.pendingNS) > 0 {
		return Message{}, fmt.Errorf("%w: unable to resolve any NS address for %s", ErrNoReachableNS, hop.refZone)
	}
	return Message{}, ErrNoReachableNS
}

func (c *DelegationChecker) queryServerSet(
	ctx context.Context,
	state *walkState,
	servers []netip.Addr,
	tried map[netip.Addr]bool,
	currentZone Name,
	qname Name,
	qtype Type,
) (msg Message, ok bool, servFailCount int, nonAuthAnswer Message, hasNonAuthAnswer bool, lastErr error) {
	attempts := 0
	for _, srv := range servers {
		if attempts >= maxServersPerHop {
			break
		}
		if tried[srv] {
			continue
		}
		tried[srv] = true
		attempts++

		if state.queries >= c.maxQueries {
			return Message{}, false, servFailCount, nonAuthAnswer, hasNonAuthAnswer, fmt.Errorf("%w (%d)", ErrMaxQueries, c.maxQueries)
		}
		state.queries++

		addrPort := netip.AddrPortFrom(srv, 53).String()
		resp, err := c.exchangeQuery(ctx, addrPort, qname, qtype, false)
		if err != nil {
			lastErr = err
			continue
		}
		switch resp.Header.RCode {
		case RCodeServFail:
			servFailCount++
			lastErr = fmt.Errorf("%w from %s for %s %s", ErrServFail, addrPort, qname, qtype)
			continue
		case RCodeRefused, RCodeFormErr, RCodeNotImp, RCodeBadVers, RCodeNotAuth:
			lastErr = fmt.Errorf("dns: %s from %s for %s %s", resp.Header.RCode, addrPort, qname, qtype)
			continue
		case RCodeNXDomain:
			if resp.Header.Authoritative {
				return resp, true, servFailCount, nonAuthAnswer, hasNonAuthAnswer, nil
			}
			if !hasNonAuthAnswer {
				nonAuthAnswer = resp
				hasNonAuthAnswer = true
			}
			continue
		case RCodeNoError:
			if hasAnswerType(&resp, qname, qtype) || hasAnswerType(&resp, qname, TypeCNAME) {
				if resp.Header.Authoritative {
					return resp, true, servFailCount, nonAuthAnswer, hasNonAuthAnswer, nil
				}
				if !hasNonAuthAnswer {
					nonAuthAnswer = resp
					hasNonAuthAnswer = true
				}
				continue
			}
			refZone, _, hasRef := extractReferral(&resp, qname)
			if hasRef {
				if !refZone.IsSubdomainOf(currentZone) || refZone.Equal(currentZone) {
					if resp.Header.Authoritative {
						return resp, true, servFailCount, nonAuthAnswer, hasNonAuthAnswer, nil
					}
					lastErr = fmt.Errorf("%w: referral to %s did not descend from %s", ErrDelegationLoop, refZone, currentZone)
					continue
				}
				return resp, true, servFailCount, nonAuthAnswer, hasNonAuthAnswer, nil
			}
			if !resp.Header.Authoritative {
				lastErr = fmt.Errorf("dns: non-authoritative empty response from %s for %s %s", addrPort, qname, qtype)
				continue
			}
			return resp, true, servFailCount, nonAuthAnswer, hasNonAuthAnswer, nil
		default:
			return resp, true, servFailCount, nonAuthAnswer, hasNonAuthAnswer, nil
		}
	}
	return Message{}, false, servFailCount, nonAuthAnswer, hasNonAuthAnswer, lastErr
}

func (c *DelegationChecker) resolveNameserverAddrs(
	ctx context.Context,
	state *walkState,
	nsName Name,
	depth int,
) ([]netip.Addr, error) {
	nsName = nsName.Lower()
	nsKey := nsName.wire
	if state.resolvingNS[nsKey] {
		return nil, nil
	}
	state.resolvingNS[nsKey] = true
	defer delete(state.resolvingNS, nsKey)

	v4, err4 := c.resolveNSAddrs(ctx, state, nsName, TypeA, depth)
	if errors.Is(err4, ErrMaxQueries) && len(v4) == 0 {
		return nil, err4
	}
	v6, err6 := c.resolveNSAddrs(ctx, state, nsName, TypeAAAA, depth)
	if errors.Is(err6, ErrMaxQueries) && len(v4) == 0 && len(v6) == 0 {
		return nil, err6
	}
	return interleaveAddrs(v4, v6), nil
}

func (c *DelegationChecker) resolveNSAddrs(
	ctx context.Context,
	state *walkState,
	nsName Name,
	qtype Type,
	depth int,
) ([]netip.Addr, error) {
	out, err := c.resolveIterative(ctx, state, nsName, qtype, depth)
	if err != nil {
		return nil, err
	}
	if out.rcode != RCodeNoError {
		return nil, nil
	}
	return extractAddrs(&out.msg, SectionAnswer, out.finalQName, qtype), nil
}

// exchangeQuery constructs a DNS query with internal/dns.Builder (EDNS0 1232B), sends it over
// UDP, and automatically retries over TCP when the response has TC=1.
func (c *DelegationChecker) exchangeQuery(
	ctx context.Context,
	serverAddr string,
	qname Name,
	qtype Type,
	rd bool,
) (Message, error) {
	id, err := randomQueryID()
	if err != nil {
		return Message{}, err
	}
	wire, err := buildQueryMessage(id, qname, qtype, rd)
	if err != nil {
		return Message{}, err
	}

	qctx, cancel := context.WithTimeout(ctx, c.perQueryTimeout)
	defer cancel()

	respWire, err := c.exchange(qctx, serverAddr, wire, false)
	if err != nil {
		return Message{}, err
	}
	msg, err := unpackAndVerifyResponse(respWire, id, qname, qtype)
	if err != nil {
		return Message{}, err
	}

	if msg.Header.Truncated {
		tcpCtx, tcpCancel := context.WithTimeout(ctx, c.perQueryTimeout)
		defer tcpCancel()

		respWire, err = c.exchange(tcpCtx, serverAddr, wire, true)
		if err != nil {
			return Message{}, err
		}
		msg, err = unpackAndVerifyResponse(respWire, id, qname, qtype)
		if err != nil {
			return Message{}, err
		}
	}

	return msg, nil
}

func buildQueryMessage(id uint16, qname Name, qtype Type, rd bool) ([]byte, error) {
	var (
		b   Builder
		buf [MinUDPSize]byte
	)
	b.Reset(buf[:], Header{
		ID:               id,
		Opcode:           OpcodeQuery,
		RecursionDesired: rd,
	})
	if err := b.SetEDNS(EDNS{UDPSize: delegationEDNSUDPSize}); err != nil {
		return nil, err
	}
	if err := b.AddQuestion(Question{
		Name:  qname,
		Type:  qtype,
		Class: ClassIN,
	}); err != nil {
		return nil, err
	}
	msg, err := b.Finish()
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(msg))
	copy(out, msg)
	return out, nil
}

func unpackAndVerifyResponse(respWire []byte, id uint16, qname Name, qtype Type) (Message, error) {
	var msg Message
	if err := msg.Unpack(respWire); err != nil {
		return Message{}, fmt.Errorf("unpack dns response: %w", err)
	}
	if !msg.Header.Response {
		return Message{}, fmt.Errorf("%w: expected response bit QR=1", ErrFormat)
	}
	if msg.Header.Opcode != OpcodeQuery {
		return Message{}, fmt.Errorf("%w: unexpected response opcode %d", ErrFormat, msg.Header.Opcode)
	}
	if msg.Header.ID != id {
		return Message{}, fmt.Errorf("%w: response ID mismatch (got %d, want %d)", ErrFormat, msg.Header.ID, id)
	}
	if msg.HasQuestion {
		if !msg.Question.Name.Equal(qname) || msg.Question.Type != qtype || msg.Question.Class != ClassIN {
			return Message{}, fmt.Errorf("%w: response question mismatch", ErrFormat)
		}
	} else if msg.Header.RCode == RCodeNoError || msg.Header.RCode == RCodeNXDomain {
		return Message{}, fmt.Errorf("%w: response missing question section", ErrFormat)
	}
	return msg, nil
}

func randomQueryID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, fmt.Errorf("generate dns query id: %w", err)
	}
	return binary.BigEndian.Uint16(b[:]), nil
}

// defaultExchange performs a single UDP or TCP DNS exchange using Go's standard net package.
func defaultExchange(ctx context.Context, serverAddr string, query []byte, useTCP bool) ([]byte, error) {
	if len(query) > MaxMessageLen {
		return nil, ErrNoSpace
	}
	network := "udp"
	if useTCP {
		network = "tcp"
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, network, serverAddr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, err
		}
	}

	if !useTCP {
		if _, err := conn.Write(query); err != nil {
			return nil, err
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		return buf[:n], nil
	}

	// TCP framing: 2-byte big-endian length prefix (RFC 1035 §4.2.2).
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(query)&0xffff))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < headerLen {
		return nil, ErrHeader
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func flattenRootHintAddrs(hints []RootHint) []netip.Addr {
	var v4, v6 []netip.Addr
	for _, h := range hints {
		for _, a := range h.Addrs {
			if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.Is4In6() || a.Zone() != "" || a == ipv4Broadcast {
				continue
			}
			if a.Is4() {
				if !slices.Contains(v4, a) {
					v4 = append(v4, a)
				}
			} else if !slices.Contains(v6, a) {
				v6 = append(v6, a)
			}
		}
	}
	return interleaveAddrs(v4, v6)
}

func interleaveAddrs(v4, v6 []netip.Addr) []netip.Addr {
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	for i := 0; i < len(v4) || i < len(v6); i++ {
		if i < len(v4) {
			out = append(out, v4[i])
		}
		if i < len(v6) {
			out = append(out, v6[i])
		}
	}
	return out
}

func normalizeResolverAddr(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("%w: empty resolver address", ErrNoResolvers)
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr.Zone() != "" || addr == ipv4Broadcast {
			return "", fmt.Errorf("dns: disallowed resolver IP %q", s)
		}
		return netip.AddrPortFrom(addr, 53).String(), nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		return "", fmt.Errorf("dns: invalid resolver address %q: %w", s, err)
	}
	if ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() || ap.Addr().Is4In6() || ap.Addr().Zone() != "" || ap.Addr() == ipv4Broadcast || ap.Port() == 0 {
		return "", fmt.Errorf("dns: disallowed resolver address %q", s)
	}
	return ap.String(), nil
}

func hasAnswerType(msg *Message, owner Name, qtype Type) bool {
	for r := range msg.Records(SectionAnswer) {
		if r.Class == ClassIN && r.Type == qtype && r.Name.Equal(owner) {
			return true
		}
	}
	return false
}

func followAnswerCNAME(msg *Message, qname Name, zone Name, stayInZone bool, seen map[string]bool) (target Name, followed bool, loop bool) {
	cur := qname
	for {
		var next Name
		found := false
		for r := range msg.Records(SectionAnswer) {
			if r.Class == ClassIN && r.Type == TypeCNAME && r.Name.Equal(cur) {
				t, ok := DataTarget(TypeCNAME, r.Data)
				if ok {
					next = t.Lower()
					found = true
					break
				}
			}
		}
		if !found {
			return cur, followed, false
		}
		followed = true
		key := next.wire
		if seen[key] {
			return Name{}, true, true
		}
		seen[key] = true
		cur = next
		// In iterative mode, never follow a second CNAME hop inside the same response unless
		// the server is authoritative and the intermediate target stays within currentZone.
		if stayInZone && (!msg.Header.Authoritative || !cur.IsSubdomainOf(zone)) {
			return cur, true, false
		}
	}
}

func resolveInAnswerCNAME(msg *Message, qname Name) (Name, error) {
	seen := map[string]bool{qname.Lower().wire: true}
	target, followed, loop := followAnswerCNAME(msg, qname, Name{}, false, seen)
	if loop {
		return Name{}, fmt.Errorf("%w: CNAME loop from %s", ErrDelegationLoop, qname)
	}
	if !followed {
		return qname, nil
	}
	return target, nil
}

func extractReferral(msg *Message, qname Name) (refZone Name, nsNames []Name, ok bool) {
	var seen map[string]bool
	for r := range msg.Records(SectionAuthority) {
		if r.Class != ClassIN || r.Type != TypeNS {
			continue
		}
		if !qname.IsSubdomainOf(r.Name) {
			continue
		}
		target, valid := DataTarget(TypeNS, r.Data)
		if !valid {
			continue
		}
		if !ok {
			refZone = r.Name.Lower()
			seen = make(map[string]bool)
			ok = true
		}
		if !r.Name.Equal(refZone) {
			continue
		}
		tLower := target.Lower()
		if !seen[tLower.wire] {
			seen[tLower.wire] = true
			nsNames = append(nsNames, tLower)
		}
	}
	return refZone, nsNames, ok && len(nsNames) > 0
}

func extractBailiwickGlue(msg *Message, parentZone, refZone Name, refNS []Name) []netip.Addr {
	nsSet := make(map[string]bool, len(refNS))
	for _, n := range refNS {
		nsSet[n.Lower().wire] = true
	}

	var v4, v6 []netip.Addr
	for r := range msg.Records(SectionAdditional) {
		if r.Class != ClassIN || (r.Type != TypeA && r.Type != TypeAAAA) {
			continue
		}
		owner := r.Name.Lower()
		if !nsSet[owner.wire] {
			continue
		}
		// Bailiwick guard: only accept glue inside the referring zone or delegated child zone.
		if !owner.IsSubdomainOf(refZone) && !owner.IsSubdomainOf(parentZone) {
			continue
		}
		addr, ok := parseWireAddr(r.Type, r.Data)
		if !ok {
			continue
		}
		if addr.Is4() {
			if !slices.Contains(v4, addr) {
				v4 = append(v4, addr)
			}
		} else {
			if !slices.Contains(v6, addr) {
				v6 = append(v6, addr)
			}
		}
	}
	return interleaveAddrs(v4, v6)
}

func ungluedNSNames(msg *Message, parentZone, refZone Name, refNS []Name) []Name {
	glued := make(map[string]bool, len(refNS))
	for r := range msg.Records(SectionAdditional) {
		if r.Class != ClassIN || (r.Type != TypeA && r.Type != TypeAAAA) {
			continue
		}
		owner := r.Name.Lower()
		if !owner.IsSubdomainOf(refZone) && !owner.IsSubdomainOf(parentZone) {
			continue
		}
		if _, ok := parseWireAddr(r.Type, r.Data); ok {
			glued[owner.wire] = true
		}
	}
	var out []Name
	for _, ns := range refNS {
		if !glued[ns.Lower().wire] {
			out = append(out, ns)
			if len(out) >= maxNSResolveTargets {
				break
			}
		}
	}
	return out
}

func extractAddrs(msg *Message, sect Section, owner Name, qtype Type) []netip.Addr {
	var out []netip.Addr
	for r := range msg.Records(sect) {
		if r.Class != ClassIN || r.Type != qtype || !r.Name.Equal(owner) {
			continue
		}
		addr, ok := parseWireAddr(r.Type, r.Data)
		if ok && !slices.Contains(out, addr) {
			out = append(out, addr)
		}
	}
	return out
}

func parseWireAddr(rrType Type, data []byte) (netip.Addr, bool) {
	switch rrType {
	case TypeA:
		if len(data) != 4 {
			return netip.Addr{}, false
		}
	case TypeAAAA:
		if len(data) != 16 {
			return netip.Addr{}, false
		}
	default:
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(data)
	if !ok || addr.IsUnspecified() || addr.IsMulticast() || addr.Is4In6() || addr == ipv4Broadcast {
		return netip.Addr{}, false
	}
	return addr, true
}

func extractNSNames(msg *Message, sect Section, owner Name) []Name {
	var (
		out  []Name
		seen = make(map[string]bool)
	)
	for r := range msg.Records(sect) {
		if r.Class != ClassIN || r.Type != TypeNS || !r.Name.Equal(owner) {
			continue
		}
		target, ok := DataTarget(TypeNS, r.Data)
		if !ok {
			continue
		}
		t := target.Lower()
		if !seen[t.wire] {
			seen[t.wire] = true
			out = append(out, t)
		}
	}
	return out
}

func extractFirstSOA(msg *Message, owner Name) (SOA, bool) {
	for r := range msg.Records(SectionAnswer) {
		if r.Class == ClassIN && r.Type == TypeSOA && r.Name.Equal(owner) {
			soa, err := ReadSOA(r.Data)
			if err == nil {
				return soa, true
			}
		}
	}
	return SOA{}, false
}

func extractTXTRecords(msg *Message, owner Name) ([]string, error) {
	var out []string
	for r := range msg.Records(SectionAnswer) {
		if r.Class != ClassIN || r.Type != TypeTXT || !r.Name.Equal(owner) {
			continue
		}
		val, err := decodeTXTRData(r.Data)
		if err != nil {
			return nil, err
		}
		out = append(out, val)
	}
	return out, nil
}

// decodeTXTRData decodes RFC 1035 §3.3.14 TXT RDATA, concatenating multiple character-strings
// within a single TXT RR into one string.
func decodeTXTRData(data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("%w: empty TXT RDATA", ErrData)
	}
	var b strings.Builder
	for i := 0; i < len(data); {
		n := int(data[i])
		i++
		if i+n > len(data) {
			return "", fmt.Errorf("%w: truncated TXT character-string", ErrData)
		}
		b.Write(data[i : i+n])
		i += n
	}
	return b.String(), nil
}

func normalizeUniqueNames(names []Name) []Name {
	var (
		out  []Name
		seen = make(map[string]bool, len(names))
	)
	for _, n := range names {
		low := n.Lower()
		if !seen[low.wire] {
			seen[low.wire] = true
			out = append(out, low)
		}
	}
	return out
}

func mergeUniqueNames(dst, src []Name) []Name {
	seen := make(map[string]bool, len(dst)+len(src))
	for _, n := range dst {
		seen[n.Lower().wire] = true
	}
	for _, n := range src {
		low := n.Lower()
		if !seen[low.wire] {
			seen[low.wire] = true
			dst = append(dst, low)
		}
	}
	return dst
}

func matchExpectedNS(found, expected []Name) (matched, missing []Name) {
	foundSet := make(map[string]bool, len(found))
	for _, n := range found {
		foundSet[n.Lower().wire] = true
	}
	for _, exp := range expected {
		if foundSet[exp.Lower().wire] {
			matched = append(matched, exp)
		} else {
			missing = append(missing, exp)
		}
	}
	return matched, missing
}

func formatMissingNSReason(found, missing []Name) string {
	missStr := make([]string, len(missing))
	for i, n := range missing {
		missStr[i] = n.String()
	}
	if len(found) == 0 {
		return fmt.Sprintf("no NS records found; missing expected NS: %s", strings.Join(missStr, ", "))
	}
	foundStr := make([]string, len(found))
	for i, n := range found {
		foundStr[i] = n.String()
	}
	return fmt.Sprintf("missing expected NS (%s); found: %s", strings.Join(missStr, ", "), strings.Join(foundStr, ", "))
}

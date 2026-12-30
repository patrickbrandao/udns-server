# DNS protocol

The server has its own implementation of the DNS protocol. This page describes how queries are received and answered, how
messages are read and written, and how records are written in text. It grows with each feature.

`serve` answers with the zones of its [database](storage.md), kept in memory: a change is in the answers right after it is
on disk, without a restart.

## Answers

| Question | Answer |
|---|---|
| Name and type that exist | the records, with `AA` |
| Name that exists, without that type | no records, with the SOA of the zone in the authority section |
| Name that only exists as the parent of another one | the same: not `NXDOMAIN` |
| Name that does not exist | `NXDOMAIN`, with the SOA |
| Name that a wildcard covers | the records of the wildcard, with the name of the question |
| Name at or below a delegation | the NS records, and the addresses of the servers that the zone has, without `AA` |
| DS of a delegation | the records of the parent zone, also when the server has the other zone too: see below |
| Name that is an alias (CNAME) | the CNAME and, when the target is in the same zone, the answer for the target |
| Zone that the server does not have | `REFUSED` |
| Any, in a server that has not received its first whole copy | `SERVFAIL` |
| Type `ANY` | a single set of the name: the one with the shortest data (RFC 8482) |
| Type `AXFR` or `IXFR` (unless authorized by `allow_transfer`; see [Zone transfers](transfers.md)), or a class other than `IN` | `REFUSED` |

- The server never offers recursion: `RA` is always off, and `RD` is copied from the query.
- The names of an answer repeat the letters of the question, in the same case.
- The TTL of the SOA in a negative answer is the lowest of its own and of its last field, the minimum (RFC 2308). It is
  how long a resolver remembers that the name does not exist.
- The version of the server is not given to anyone: a question for `version.bind` is of class `CH`, and gets `REFUSED`.
- A query signed with TSIG is verified and its answer is signed with the same key (RFC 8945): see [Signed messages (TSIG)](#signed-messages-tsig).

### DS records

The DS records of a zone are in its parent zone, with the NS records of the delegation. When the server has both zones,
the parent one answers a question for them. It does so only if it has the delegation, that is, the NS records at the
name of the other zone. In these cases the zone itself answers that it has no DS:

- the parent zone is not in this server (RFC 4035, section 3.1.4.1);
- the parent zone is here and does not have the delegation. The RFC does not tell this case, and the answer is a choice
  of this server: `NXDOMAIN`, from the parent zone, would deny a zone that exists. Add the NS records to the parent
  zone, next to the DS ones;
- the parent zone delegates a name between the two. With `example.com` and `a.b.example.com` in the server, and a
  delegation of `b.example.com`, the DS records of `a.b.example.com` belong to the zone `b.example.com`, which is in
  other servers.

### Aliases

An answer follows up to 8 aliases. It stops before that at a loop, and at a target that is in another zone, even one of
the same server. The resolver goes on from the last alias with another query. When the last name does not exist, the
answer is `NXDOMAIN`, with the aliases (RFC 6604).

### Wildcards

Wildcards follow RFC 4592, which is not always what one expects:

- a wildcard covers the names that do not exist, at any depth: `*.example.com` answers for `a.b.example.com`;
- a name that exists is not covered, whatever its types: with a TXT record at `www.example.com`, a question for its
  address has no answer, even if `*.example.com` has an A record;
- neither are the names below one that exists: with the same record, `a.www.example.com` does not exist;
- NS records at a wildcard delegate nothing.

### Addresses that go along

The answer for NS, MX, SRV, SVCB or HTTPS has the addresses of the names that the records lead to, when they are in the
same zone. They are left out when there is no room. In a delegation, though, the addresses of the servers whose names
are inside the delegated zone are needed: without room for all of them, the answer has `TC` (RFC 9471).

### Size

| Transport | Largest answer |
|---|---|
| UDP, query without EDNS | 512 bytes |
| UDP, query with EDNS | the size that the client takes, from 512 to 1232 bytes |
| TCP | 65535 bytes |

An answer that does not fit has `TC` and no records, so that the client asks again over TCP. A record is never sent
without the others of its set, and the answer to a forged address is no longer than needed.

Over TCP there is one answer that may not fit: a delegation to many servers with many addresses each. The client has no
larger transport to ask over, so the answer has all the NS records and the sets of addresses that fit, with `TC` because
some are missing. A set that does not fit does not keep out a smaller one after it. Over TCP this is also so for the
addresses that only go along; over UDP, none goes after the first set that does not fit.

### Zones with problems

Two servers can accept, at the same time, edits that are only good one without the other. The zone that results is
answered as it is: an MX record that leads to an alias is served, and so on. A zone without a SOA answers with the
records that it has, and with `SERVFAIL` where the answer would be negative.

### Defects

If an answer fails because of a defect in the server, the client receives `SERVFAIL`, with the question and the OPT
record of the query if they could be read. The server goes on, and the log has `panic while answering a DNS message`,
with the name asked for and where it happened, at most once a minute. The field `not_logged` counts the other ones. The
address of the client is not in the log.

## Addresses and transports

`dns.listen` is a single address, for both UDP and TCP:

| Value | Where it listens |
|---|---|
| `:53` | every address, over IPv4 and IPv6. If the machine has only one of them, the log has a warning and the server goes on |
| `0.0.0.0:53` | every IPv4 address, and no IPv6 one |
| `[::]:53` | every IPv6 address, and no IPv4 one |
| `192.0.2.1:53`, `[2001:db8::1]:53` | that address |
| `ns1.example.net:53` | every address of the name, when the server starts |

The answer to a UDP query leaves from the address that the query was sent to, also when the machine has several. Queries
sent to a multicast or broadcast address are ignored, including the broadcast address of a subnet, such as `192.0.2.255`
(on macOS, which is only for development, that one is answered).

Over TCP, a client may send several queries without waiting for the answers, up to 16 at a time, and has to look at the
identifier of each answer, because they may come in another order (RFC 7766).

## Limits against abuse

The per-network rate thresholds are configured with `dns.rate_limit` (equal answers) and `dns.rate_limit_network`
(all answers), and `dns.rate_limit_exempt` lists the networks exempt from all five DNS rate limiters (UDP, plain TCP
`DNS UPDATE`, DoT, DoH and DoQ). [Metrics](metrics.md#dns-service) count what the limits held back.

### Answers over UDP

The address of a UDP query may be forged, to have the answers sent to a victim. So there are two limits of answers to
each network, which is an IPv4 /24 or an IPv6 /56:

| Limit | Answers in a second |
|---|---|
| Equal answers | 20 |
| All answers, whatever the name and the response code | 200 |

Above either of them, half of the answers are not sent, and half have `TC` and no records: they are no longer than the
query, and a real client asks again over plain TCP, which imposes no answer rate limit on `QUERY` lookups (plain TCP
`DNS UPDATE` messages, however, are subject to a dedicated per-network `UPDATE` rate limiter and per-source update queue
quota). Those do not count as answers for the limits, so a flood of queries for one name does not use up the 200 answers
of the other names.

Messages that carry a TSIG record draw more from both UDP limits because verifying HMAC scales with message length
(`2 + len/512` units, so a 148-byte signed request counts as 2 answers and a 1232-byte one counts as 4). When the rate
limiter truncates a signed UDP answer, it re-signs the truncated `TC` answer so a legitimate client can verify it and retry
over TCP.

Equal answers have the same response code and the same name, in any case of letters and whatever the type. These also
count as equal:

- the answers for all names that do not exist in a zone;
- the ones for all names that the same wildcard covers, or that are below the same delegation;
- all that only have a response code, such as `REFUSED`, `FORMERR`, `NOTIMP` and `SERVFAIL`, whatever the name is.

Exempt the networks of resolvers that ask a lot, or of a monitoring system. Each limit uses about 1.6 MB of memory, with
any number of networks.

When a source network enters or leaves the blocked state, the server emits a `service` log record
(`DNS response rate limit block` at `warn`, or `DNS response rate limit unblock` at `info`) instead of logging every
throttled packet. Transition logging is globally bounded by a token bucket (burst of 16 events, sustained refill rate
of 2/s per limiter), with suppressed transitions reported in the `not_logged` field on the next emitted record so a
spoofed UDP flood across many networks cannot saturate `service.log` or rotate away `security` records.

### TCP connections

| Limit | Value | What happens |
|---|---|---|
| Time to receive a whole query, from the start of the connection or from the previous one | 10 seconds | the connection is closed |
| Time for the client to take an answer | 10 seconds, or less: see below | the connection is closed |
| Connections of one source: an IPv4 address or an IPv6 /56 | 50 | the new one is closed |
| Connections in total, or as many as the file descriptors of the process allow | 1000 | the one that has been longest without use is closed, and the new one is accepted |
| Memory for messages and answers, of all connections together | 8 MB | the connection that uses the most is closed |

A client that sends one byte at a time, or that announces a message and does not send it, is not using the connection: the
10 seconds do not start again. A connection is also closed after a malformed message, whose answer is `FORMERR`, and
when what arrives is not a query.

The 10 seconds to take an answer are not a right of each one. The system also closes a connection when, for about 10
seconds, the client has not made room for the next part of what there is to send. So a client that reads too slowly to
make that room is closed after about 10 seconds in total, however many answers it was taking. One that is slow but does
make room goes on for as long as it needs. In one measurement, clients that read 1,000 and 2,500 bytes in a second were
closed, and one that read 4,000 received everything in 28 seconds.

A connection that ends counts in the limits until the client has received all the answers, for up to 10 seconds more.
After that, the rest is thrown away, and the client sees the connection reset. So a client that asks and does not read
leaves no data in the system that is not counted. When the server stops, it waits for the clients in the same way, but for
up to 2 seconds in total.

What the limits do not count is the record, without data, that the system keeps of a connection that the server closed
first and whose client has everything: for 10 seconds when the client does not close its side, and for 60 after it does
(`TIME-WAIT`). With 200 such connections in a second, there are about 2,000 of them when no client closes its side, and
12,000 when each one does at once. The worst case is about 14,000, when each one closes its side at the end of the 10
seconds and the 60 begin there. Linux has its own limit for both kinds together, `net.ipv4.tcp_max_tw_buckets`, and
keeps none above it.

The log has `too many TCP connections to the DNS service` at most once a minute.

When `dns.proxy_protocol` is configured, plain TCP connections from trusted L4 proxies are exempt from the 50-connection
per-source limit on the proxy's own peer address so distinct clients can exceed 50 aggregate connections through the same
proxy. Immediately after reading the PROXY Protocol v1/v2 header, the connection's accounting is transferred atomically
to the real client source (`/32` IPv4 unmapped or `/56` IPv6) and enforced against the same 50-connection per-source
limit (counting refusals in `udns_dns_tcp_connections_refused_total`). PROXY Protocol never applies to DoT (`dot.listen`).

## Counts and times of the answers

The server counts the answers that it sends, by transport, type and response code, and how long they take.
[Metrics](metrics.md#dns-service) has the names.

- An answer counts when the system takes it to send. One that the limits hold back, or that the system refuses because
  the client has no route, does not count. One with `TC` does.
- The types that a zone may have, the ones of DNSSEC and `ANY`, `AXFR` and `IXFR` have a counter each. Any other type of a
  question counts as `other`, and an answer without a question, because it could not be read, as `none`. So there are at
  most 650 counters, whatever the clients ask for.
- The times are in ranges from 10 microseconds to one second, and one of the bounds is 5 milliseconds.

| Part of the time | UDP | TCP |
|---|---|---|
| Waiting in the system until the server reads the message | no | no |
| Receiving the rest of the message | there is none | no |
| Waiting while the connection has 16 queries without an answer | there is none | no |
| Waiting for the server to have a free worker | there is none | yes |
| Reading the message, finding the answer and writing it | yes | yes |
| The limits of answers | yes | none for `QUERY` (`DNS UPDATE` uses a dedicated per-network `UPDATE` rate limiter and per-source queue quota) |
| Giving the answer to the system | yes | no: it waits for a client that does not read, as do the answers after it |
| The network | no | no |

A server with more queries than it can answer leaves them waiting in the system, where these times do not see them: to know
how long a client waits, measure it at the client.

Each goroutine that answers has its own counters, of about 3 KB, so they do not wait for one another. To count an answer
and take its time costs about 0.1 microseconds of CPU, which is 0.1% of one CPU with 10,000 queries in a second. These are
the best of 40 to 60 short runs before and after the counters, in Linux on an Apple M2 that had other work too, so the last
digits mean little:

| Measurement, for one query | Before | After |
|---|---|---|
| UDP, without the system, one CPU | 0.53 µs | 0.66 µs |
| UDP, without the system, 8 CPUs | 0.25 µs | 0.29 µs |
| UDP with the client, over the loopback interface, one CPU | 5.6 µs | 5.8 µs |
| UDP with the clients, over the loopback interface, 8 CPUs | 7.3 µs | 7.8 µs |
| TCP with the client, over the loopback interface, one CPU | 7.0 µs | 7.5 µs |
| TCP with the clients, over the loopback interface, 8 CPUs | 6.6 µs | 6.6 µs |

With 8 CPUs, counting alone takes 0.02 µs for each answer, and would take 0.09 µs with the same counters for every
goroutine. The measurements are `BenchmarkReadUDP`, `BenchmarkListener` and `BenchmarkTally`, in `internal/server`.

## Messages that are read

| Message | What happens |
|---|---|
| Shorter than the 12-byte header | dropped: there is nothing to answer |
| Longer than 1232 bytes, over UDP, except for a response | `FORMERR`, with only a header: it is the size that the server announces |
| Response (`QR` flag) | dropped: an answer to it could start a loop between two servers |
| Query with records that only other messages have | `FORMERR`, without reading the rest |
| Malformed after the header | `FORMERR` |
| Operation that the server does not support | `NOTIMP`, whatever the rest of the message looks like |
| EDNS version other than 0 | `BADVERS` |

A message is malformed when, for example:

- it ends before what it declares, or has bytes left after the last record;
- it has more than one question (RFC 9619), or it is a query without any;
- a name is longer than 255 bytes, a label is longer than 63, or a compression pointer does not point back to a
  name that ends before the one being read, or a name goes through more than 127 pointers;
- it has more than one OPT record, or one outside the additional section or whose name is not a single zero byte, or
  EDNS options that are cut;
- it has a TSIG record that is not the last one;
- its compressed names are made to take long to read: see below.

A query is also malformed, from its header alone, when it has an answer, more than one record in the authority section
(an IXFR has one) or more than two in the additional section (OPT and TSIG).

EDNS options that the server does not know are ignored. A UDP size below 512 bytes counts as 512. A TTL above
2147483647 counts as zero (RFC 2181).

### Limit of work for each message

A compressed name may take 2 bytes of a message and more than 250 steps to read, each step being a label or a pointer.
The server reads all the names of a message in at most one and a half steps for each byte of the message, whatever the
message has, and answers `FORMERR` to one that needs more.

A message that follows the RFCs does not get there. The labels of a name count once, where they are written, however
many names are compressed with them and in whatever order, so a message takes at most half a step for each byte, with
any number of records, names of any length and as much compression as possible. This includes names compressed with the
question, or with a name in data that the server does not look into, such as the target of an HTTPS record in a DNS
UPDATE, because those names are written whole (RFC 3597 and RFC 9460). Only a message with many pointers to compressed
names inside such data can reach the limit.

## Messages that are written

- A record is written whole or left out. When a record of the answer or of the authority does not fit, the answer
  has the `TC` flag, and the client repeats the query over TCP. A record of the additional section that does not fit
  is left out without `TC`, unless the answer is of no use without it (RFC 2181, section 9).
- The answer to a query with EDNS always has its OPT record, also when it is cut.
- Names are compressed, except in the data of the types where RFC 3597 does not allow it. The letters of a name keep
  their case: a name is only compressed with another one written the same way.

## Signed messages (TSIG)

A client signs a message with a secret that it shares with the server, in a TSIG record at the end of the message (RFC
8945). The server verifies the signature and checks for replays before it looks at the records of the message, and signs its
answer with the same key. Both regular queries (`QUERY`) and dynamic updates (`UPDATE`) are verified and signed; `UPDATE`
requires TSIG.

| Setting | Value |
|---|---|
| Algorithms | `hmac-sha256` (default) and `hmac-sha512`; each key has one |
| Secret | at least 32 bytes for `hmac-sha256` and 64 for `hmac-sha512` |
| Clock | the time of the client and of the server differ by up to 300 seconds, or less if the client asks for it (`fudge`) |
| Truncated signature | accepted from half of its length on: 16 bytes for `hmac-sha256` and 32 for `hmac-sha512`; the one of the answer has the same length as the one of the request |

Names of keys and of algorithms ignore the case of letters. `dig` and `nsupdate` truncate the signature when the name of
the algorithm in the key has a length in bits, such as `hmac-sha256-128`, and still send the name `hmac-sha256`.

dnspython sends the name with the length instead: its `HMAC_SHA256_128` and `HMAC_SHA512_256` are algorithms of other
names, `hmac-sha256-128` and `hmac-sha512-256`, which the server refuses with `BADKEY`. With dnspython, use
`hmac-sha256` (`HMAC_SHA256`) or `hmac-sha512` (`HMAC_SHA512`), whose signatures are always whole: there is no way to send
a truncated signature to this server with dnspython.

| Problem | Answer | TSIG record of the answer |
|---|---|---|
| Unknown key, expired key, unknown algorithm, or a key used with another algorithm | `NOTAUTH` | `BADKEY`, not signed |
| Signature that does not match | `NOTAUTH` | `BADSIG`, not signed |
| Time too far from the one of the server, repeated message, or signed before server start | `NOTAUTH` | `BADTIME`, signed, with the time of the server |
| TSIG record that is malformed or not the last one, or, with a known key, a signature shorter than half or longer than whole | `FORMERR` | none |

`dig` and `nsupdate` show `BADTIME` as "clocks are unsynchronized": synchronize the clock of the client. `hmac-md5`,
`hmac-sha1` and the other algorithms are not accepted, so `BADKEY` can also mean that the client uses the wrong one.

### Replay protection

The server keeps an atomic in-memory replay table per TSIG key covering the 300-second clock-skew window, with fixed
bounds (up to 64 distinct digests per key per second, 1,024 digests per key in the window, and 4,096 active keys):

- **Identical retransmissions** are always refused with `NOTAUTH` and `BADTIME`, even if the client retransmits the same
  UDP packet after a lost response. Use TCP (`nsupdate -v`) or sign a fresh message on retry.
- **Legitimate out-of-order requests** from multiple clients sharing the same key are accepted within the 300-second
  window as long as each digest is distinct, the timestamp is not older than the server start time, and the per-second and
  per-key limits are not exceeded. When a per-key or global limit forces eviction of older entries, a floor timestamp is
  advanced so evicted timestamps can never be replayed.
- **After a server restart**, any message signed before the server started is refused with `BADTIME`, preventing replays
  of packets captured before the restart.
- **Across servers in a group**, the replay table is local to each server and is not synchronized. A packet captured on
  the network and sent to another server within 300 seconds (or the client's `fudge`, if smaller) could be accepted there.
  Point each client at a single server, use ACME-restricted keys where applicable, set a smaller `fudge` when desired, and
  include RFC 2136 prerequisites when idempotency matters.

### Truncation of signed answers

Space for the TSIG record is reserved before writing any records. If the signed answer does not fit in the UDP limit, the
server drops the answer/authority/additional records and replies with `TC`, the question, OPT (if present) and the TSIG
record so the client retries over TCP. When names are close to 255 bytes on a 512-byte UDP limit and `Question + TSIG`
exceeds 512 bytes, the server omits the question and still sends a valid signed `TC` answer with OPT (if present) and TSIG.
In the extreme case of an unsigned `BADKEY` error whose key name and unknown algorithm name alone exceed 512 bytes, the
server drops TSIG and sends a `TC` answer so the client retries over TCP.

## DNS UPDATE

Dynamic updates follow RFC 2136 and RFC 3007 on the same DNS port, over UDP, plain TCP, DoT, DoH and DoQ. Updates run on a
dedicated bounded worker pool (4 workers, global queue of 64) separate from the UDP readers and TCP/DoT query workers,
with a per-source in-flight quota of `8` updates per client network (`/32` for IPv4, `/56` for IPv6) so one or two
sources cannot saturate the global queue and disk writes never stall concurrent DNS queries. Each transport performs a
rate-limit pre-check before enqueuing an update, so rate-limited bursts are rejected before consuming queue capacity;
if either the per-source quota (`8`) or the global queue (`64`) is full, excess updates receive `SERVFAIL` immediately.
Once an update has been committed, its `NOERROR` response is never dropped by post-limiting (any extra TSIG message
cost is still charged against the network's rate budget for subsequent requests).

| Situation | Answer |
|---|---|
| Without TSIG | `REFUSED` (not signed) |
| Invalid, unknown, expired or replayed TSIG | `NOTAUTH` with TSIG error (`BADKEY`, `BADSIG`, `BADTIME`) |
| Malformed message, zone section, prerequisite or update record | `FORMERR` |
| Prerequisite or update name outside the zone | `NOTZONE` |
| Zone not hosted on this server (including subdomains that are not zones or non-`IN` class) | `NOTAUTH` |
| Key belongs to another zone, account lost permission, or outside ACME restriction | `REFUSED` |
| Attempt to change apex `SOA`/`NS`, DNSSEC-generated types, or non-editable types | `REFUSED` |
| Prerequisite not met (RFC 2136) | `YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, or `NXRRSET` |
| Server waiting for its first copy, writes stopped, or storage error | `SERVFAIL` |
| Accepted | `NOERROR`, signed with TSIG, only after committed to disk and published in memory |

- Each message is applied as a single atomic batch; if any record violates zone validation (such as `CNAME` alongside
  another type, `CNAME` at the apex, or `NS` at a wildcard), the whole message is refused with `REFUSED` and nothing
  changes.
- Account permissions, key existence/expiration, and prerequisites are re-checked inside the exclusive write turn before
  committing.
- Apex `SOA` and `NS` records cannot be added or deleted by DNS UPDATE (`REFUSED`). Deleting all RRsets at the zone apex
  (`CLASS=ANY`, `TYPE=ANY`) removes other apex types while preserving `SOA` and `NS` (RFC 2136, section 3.4.2.3).
- DNSSEC-generated types (`RRSIG`, `NSEC`, `NSEC3`, `DNSKEY`, `NSEC3PARAM`, `CDS`, `CDNSKEY`) cannot be modified via DNS
  UPDATE (`REFUSED`); the server signs accepted changes automatically.
- **ACME-restricted keys** (`acme_only`, optional `acme_name`) allow only `TXT` records whose first label is
  `_acme-challenge` inside the key's zone (and under `acme_name`, when set), in both prerequisites and updates; any other
  name, type, or delete-all operation receives `REFUSED`.
- Concurrent updates to the same name on the same server (for example, adding two `_acme-challenge` TXT values for a domain
  and its wildcard) retry optimistically so both values are kept. Across different servers at the same instant, the newest
  RRset wins, so point each ACME client at the same server.

## Names in text

A name is written as labels separated by dots, with an optional dot at the end: `www.example.com` and
`www.example.com.` are the same name, always complete. A single dot is the root. Case is kept, and ignored when names
are compared (RFC 4343).

| Character | How it is written |
|---|---|
| `"`, `(`, `)`, `;`, `@`, `\`, or a dot that is part of a label | after a backslash: `\.`, `\@` |
| Space, control character or byte outside ASCII | `\DDD`, its value in three decimal digits: `\032` |

In the data of a record, names follow the rule of zone files instead: without a dot at the end, a name is relative to
the zone, so `mail` in the zone `example.com` is `mail.example.com.`, and `mail.example.com` is
`mail.example.com.example.com.`. A single `@` is the zone itself. Data is always shown with complete names.

A `$` is accepted as it is, and shown as `\$`. An internationalized name is written in its ASCII form (`xn--...`).

## Types without a name

A type, a class or the data of a record that the server has no name for is written as in RFC 3597: `TYPE731`,
`CLASS32`, and the data as `\#`, its length in bytes and its bytes in hexadecimal, such as `\# 4 0a000001`.

The data of a known type can be given in that form too: it is checked, and shown, as the type.

## Data of records in text

The data of a record is written as in a zone file, with its fields separated by spaces. The table below summarizes the
most common types; in addition, all other active RFC record types (such as `DNAME`, `NAPTR`, `CERT`, `LOC`, `SMIMEA`,
`OPENPGPKEY`, `URI`, `ZONEMD` and `HINFO` — see [API](api.md)) and generic RFC 3597 `TYPEnnn` types can also be edited:

| Type | Fields | Example |
|---|---|---|
| A | IPv4 address | `192.0.2.1` |
| AAAA | IPv6 address | `2001:db8::1` |
| CAA | flags (0, or 128 for critical), tag, value | `0 issue "ca.example.net"` |
| CNAME | target | `www.example.net.` |
| DS | key tag, algorithm, digest type, digest in hexadecimal | `60485 13 2 d4b7...` |
| HTTPS, SVCB | priority (0 for an alias), target, parameters | `1 . alpn="h2,h3" ipv4hint=192.0.2.1` |
| MX | preference, mail server | `10 mail.example.net.` |
| NS | name server | `ns1.example.net.` |
| PTR | target | `host.example.net.` |
| SOA | primary server, mailbox, serial, refresh, retry, expire, minimum | `ns1.example.net. admin.example.net. 1 7200 600 3600000 60` |
| SRV | priority, weight, port, target | `0 5 5060 sip.example.net.` |
| SSHFP | algorithm, fingerprint type, fingerprint in hexadecimal | `4 2 9a7d...` |
| TLSA | usage, selector, matching type, data in hexadecimal | `3 1 1 0b9f...` |
| TXT | one or more strings | `"v=spf1 mx -all"` |

DNSKEY, RRSIG, NSEC, NSEC3 and NSEC3PARAM have a text form too, but only the server makes them.

### Strings

- Put a string in quotes when it has spaces, semicolons or parentheses. Without quotes, each word is a string of its
  own, and who reads a TXT record joins its strings without a space between them: `v=spf1 mx -all` would become
  `v=spf1mx-all`.
- A string has up to 255 bytes. A longer value, such as a DKIM key, is split into several: `"first part" "second part"`.
- Inside a string, `"` and `\` are written as `\"` and `\\`, and any other byte may be written as `\DDD`, in decimal.
  Text outside ASCII is accepted, stored in UTF-8 and shown as `\DDD`. Control characters need the escape.
- The data may go over several lines only inside parentheses, as registrars show DS records.
- Comments are refused, not ignored: a semicolon out of quotes is nearly always part of the value.

### Parameters of SVCB and HTTPS

| Parameter | Value |
|---|---|
| `mandatory` | list of parameters that the client has to know; each one must be in the record |
| `alpn` | list of protocols; a comma inside a name is written as `\\,` in quotes |
| `no-default-alpn` | none; needs `alpn` too |
| `port` | number from 0 to 65535 |
| `ipv4hint`, `ipv6hint` | list of addresses |
| `ech` | keys of Encrypted ClientHello (RFC 9848): the ECHConfigList that the TLS server gives, in Base64, without spaces or escapes |
| `dohpath` | URI template for DNS over HTTPS (RFC 9461), non-empty string |
| `ohttp` | none; marks Oblivious HTTP target (RFC 9540) |
| `tls-supported-groups` | comma-separated list of unique 16-bit TLS named group identifiers |
| `docpath` | URI template for DNS over CoAP, non-empty string |
| `pvd` | none; marks Provisioning Domain support |
| `oots` | integer from 0 to 100 |
| `key` and a number, such as `key65280` | any bytes, written as a string |

Items of a list are separated by commas. The parameters may come in any order, each one once, and are stored and shown
in the order of their numbers. A parameter that is not in the table is written with its number, such as `key65280`.

A record with priority 0 is an alias and has no parameters: clients ignore them (RFC 9460), so they are refused instead
of being stored without effect.

Of `ech`, only the lengths are checked: that the list is whole, and each configuration in it. Nothing tells whether the
servers have the key: with a wrong one, clients may fail to connect.

### Checks

Besides the format of each field, the server refuses:

- a digest or fingerprint whose length does not match its type, when the type is known: SHA-1, SHA-256, SHA-384 or
  SHA-512;
- an `ech` that is cut, or that has a configuration without the list around it, and parameters in an alias;
- a CAA flag other than 0 and 128 (RFC 8659), and a DNSKEY protocol other than 3 (RFC 4034);
- a name compressed inside the data.

An error says the record, the field and the reason, and does not repeat what was typed:
`record 2: MX preference: must be a number from 0 to 65535`.

## Sets of records

The records with the same name and type form a set, with a single TTL from 0 to 2147483647. A set:

- has at least one record, and only one for CNAME and SOA;
- has no duplicates: `MAIL.example.com.` and `mail.example.com.` are the same target, except in SVCB and HTTPS, whose
  data is compared byte by byte (RFC 3597);
- has up to 32 KB, counting for each record its name, 10 bytes and its data, without compression;
- is stored in the canonical order of DNSSEC, not in the order in which it was typed.

## Checks of a zone

A zone is checked as a whole, after the sets. These problems refuse an edit:

- the zone has no SOA, or no NS at its own name;
- a set whose name is not in the zone, or that is there twice, or a SOA at another name;
- a CNAME together with records of another type, or at the name of the zone;
- an MX, NS or SRV that leads to an alias of the same zone. SVCB and HTTPS may;
- NS records at a wildcard, in an edit that creates or changes them (RFC 4592, section 4.2): ones already stored or received from another server stay active with a warning.

These are only warnings, because the zone does what its records say:

| Warning | What happens |
|---|---|
| NS, MX or SRV that leads to a name of the zone without an address | mail or service unreachable; in a delegation, the zone below may be too |
| Alias that leads to a name of the zone that does not exist | `NXDOMAIN` |
| Alias in a loop, or in a chain of more than 8 | the name may never have an answer |
| Record other than an address at or below a delegation | never in an answer: it is of the other zone |
| DS without NS records at the same name, or at the name of the zone | no use |

The problems come in this order: the sets that have no place in the zone; the SOA or the NS that is missing; and then name
by name, in the canonical order of DNSSEC (RFC 4034, section 6.1), whatever the order in which the sets were given. At
each name, a CNAME together with other records comes first, and then the problems of each set, in the order of the numbers
of the types: NS (2), CNAME (5), MX (15), SRV (33), DS (43).

The time to check a zone, and to make it ready for answers, grows with its records, and not only with its sets, because
the name that each record leads to is looked for. It also grows with the length of the names. A zone of 50,000 common sets
takes about 0.03 seconds of CPU, and the worst that is known, 50,000 NS, CNAME or MX records between names of more than
120 labels, about 0.3 (on an Apple M2).

A problem says the name, the type and, when it is of one field, the field and the name in it:
`example.com. MX exchange mail.example.com.: the name is an alias (CNAME) in this zone; use the name that the alias leads to`.

## DNSSEC

A zone with DNSSEC keys is signed in memory, by each server, before it is in the answers. A question only reads
signatures that are ready. [dnssec.md](dnssec.md) has how to enable it, the steps, the waits, and how the signatures are
renewed.

### Answers

A query with the flag `DO` gets the signatures (RRSIG) of every set of the answer, and the proof of what does not exist.
Without `DO`, or in a zone without DNSSEC, the answer is the one of always, byte by byte.

| Answer | What `DO` adds |
|---|---|
| Records | their signatures |
| No records of that type | signature of the SOA, and the proof for the name |
| `NXDOMAIN` | signature of the SOA, and the proof that neither the name nor a wildcard for it exists |
| Records of a wildcard | their signatures, and the proof that the name itself does not exist |
| Aliases | the signatures of each one, and what the last name needs |
| Delegation | the DS records with their signatures, or the proof that there are none. The NS records and the addresses have no signature |
| Addresses that go along | their signatures. An address that does not fit with its signatures is left out |

- An answer that does not fit with all its signatures and proofs has `TC` and no records, and the client asks again over
  TCP. A set is never sent without its signatures unless the answer has `TC`.
- Answers with signatures are longer. With names of usual lengths, an address takes some 160 bytes instead of 60, and an
  `NXDOMAIN` some 750 bytes with NSEC3 and 350 with NSEC, instead of 100. The [limits](#answers-over-udp) count answers,
  and not bytes: with the largest answers, a network gets at most 200 of 1232 bytes in a second.
- The DNSKEY records have the TTL of the SOA. A question of type `ANY` never gets them, so that it gets the same with and
  without DNSSEC.
- A question for RRSIG gets the signatures of a single set, the one that `ANY` would get (RFC 8482, section 7). A question
  for NSEC gets the record of the name, in a zone that uses NSEC. Both do so without `DO` too.

### While a zone is not signed as it should be

The zones are signed when the server starts, for up to 6 seconds, the small ones first, and then at each edit. One that
needs more than 5,000 signatures at once, or more than 5 seconds, is signed apart: a little at a time, with half of one
processor, while the edits and the queries go on. The edit is accepted, and its answers come when the zone is ready.

| The zone | Until it is ready, answers come from |
|---|---|
| was signed, and what changed is the key or the kind of proof | the zone with the last edits, signed as before |
| was signed, and an edit changed a lot of it | the zone as it was before the edit |
| was never signed since the server started, and no DS record was shown or published | the zone, without signatures |
| the same, and a DS record was shown, confirmed, or removed for less than its TTL | nothing: `SERVFAIL` |

Once the server shows a DS record, it records that in its database and treats the key as possibly published at the registrar, even before confirmation. With a DS record at the registrar, a resolver that checks DNSSEC takes an answer without signatures as forged. With
`SERVFAIL`, it asks another server of the zone, which may have it signed. So give a zone with DNSSEC more than one server,
and do not restart all of them at the same time.

The same happens with a zone that cannot be signed, such as when the private part of its key has not arrived from the
server where it was made. The log has `a zone is not signed as it should be` with the reason, and the server tries again
every minute. What is in the answers meanwhile goes on being [renewed](dnssec.md#renewal-of-the-signatures). A signature
out of its time, which only happens for a moment after the clock jumped or if the key is not there any more, is sent all the
same, and never in silence: the log has an error, again every hour, and [metrics](metrics.md#dnssec) count the zones in each
state and the time that the signatures still have.

### Key

Each zone uses a single combined signing key (CSK, flags 257), defaulting to ECDSA P-256 with SHA-256 (algorithm 13);
all six DNSSEC algorithms are supported (`ECDSAP256SHA256`, `ECDSAP384SHA384`, `ED25519`, `ED448`, `RSASHA256` and
`RSASHA512` — see [DNSSEC](dnssec.md)). DS records for the registrar are generated with SHA-256 (type 2) and SHA-384
(type 4) digests. While the key is changed, the zone has two, and each one signs everything: who validates with
any of the two finds all the signatures that it needs. Two servers that enable DNSSEC at the same time may make two keys
with the same tag. Both sign, and who validates tries the signatures with each one.

All the servers sign their own copy of the zone with the same key. Their signatures are different, and all of them are
good.

### Signatures

- A signature is good for 14 days from the moment when it is made, and from 1 hour before it, for who has a late
  clock. An earlier or later date than that is refused by who validates, so the servers need the right time.
- In a zone with DNSSEC, any TTL above 4 days is served and signed as 4 days (RFC 6781, section 4.4.2), so a signature
  cannot expire in a non-validating cache and a huge TTL entered by mistake cannot stall disabling DNSSEC for years.
  The stored TTL does not change, and the DNSSEC status of the zone shows a warning.
- The times are compared as RFC 4034, section 3.1.5, says, so nothing happens in 2038 nor in 2106.
- An edit makes only the signatures of what it changed: the set, the SOA and, when a name or a type appears or
  disappears, one or two records of the proof. A new value of `minimum` in the SOA changes the TTL of all the proof, and so
  makes all its signatures again.
- The NS records of a delegation and the addresses below it have no signature, because they are of the other zone. The DS
  ones do.
- NS records at a wildcard delegate nothing, and are signed like any others.

### Proof of what does not exist

| | NSEC3 (default) | NSEC |
|---|---|---|
| Who can list the names of the zone | who breaks the hashes of the names, which is easy for common names | anyone |
| Names with a record | the ones with records, and the ones that only have others below them | only the ones with records |
| Longest name of the zone | 222 bytes | 255 bytes |

NSEC3 has no iterations, no salt and no opt-out (RFC 9276). The TTL of the proof is the lowest of the TTL of the SOA and of
its `minimum` (RFC 9077). The NSEC3PARAM record, which is only for servers that copy the zone, has a TTL of zero.

Use NSEC for the reverse zones of IPv6 (`ip6.arpa`), whose names are public and follow from the addresses. Their names have
many others above them that have no records: with NSEC3 each of those has a record and a signature, up to some twenty for
each address.

### Time and memory

Zones of 50,000 records, each in a set of its own, signed by one key, with one core of an Apple M2 that was busy with other
work:

| | Names of hosts, NSEC3 | Names of hosts, NSEC | IPv6 reverse, NSEC3 | IPv6 reverse, NSEC |
|---|---|---|---|---|
| Signatures | 100,005 | 100,004 | 1,104,373 | 100,004 |
| Signing all of it | 2.6 s | 3.3 s | 28 s | 3.4 s |
| Memory, besides the records | 9.6 MiB | 9.6 MiB | 115 MiB | 9.6 MiB |
| Making the proof, with no signature | 16 ms | 4 ms | 337 ms | 6 ms |
| Signing again after one edit | 9 ms | 13 ms | 117 ms | 49 ms |

- The reverse zone has addresses spread at random over a /32, which is the worst case. Addresses near one another share most
  of the names above them.
- A signature takes 82 bytes, and a record of the proof 24. A signature takes about 30 microseconds to make.
- An edit shares with the zone of before the signatures that did not change. With NSEC3, it only hashes the names that are
  new.
- With two keys, the signatures take twice the time and the memory.

To measure it again: `go test -run '^$' -bench . -benchtime 3x -cpu 1 ./internal/dnssec`.

With the database, in a Linux container with 1 CPU and 256 MB, on the same machine, and 30 edits of one record each:

| | 1 zone of 10,000 | 1 zone of 50,000 | 500 zones of 100 | IPv6 reverse of 50,000, NSEC | IPv6 reverse of 50,000, NSEC3 |
|---|---|---|---|---|---|
| Ready for queries after | 1.7 s | 6.4 s | 6 to 7 s | 7.2 s | 8.6 s |
| All signed after | 1.7 s | 8.3 s | 8 to 9 s | 13.8 s | 3 minutes |
| An edit, from the request until it is in the answers: median, worst | 16 ms, 41 ms | 38 ms, 56 ms | 3 ms, 11 ms | 64 ms, 83 ms | 134 ms, 232 ms |
| Largest memory of the process | 35 MiB | 94 MiB | 77 MiB | 116 MiB | 210 MiB, see below |

- While a zone was signed apart, and during the edits, half of the queries had an answer in 0.15 ms and 99% in up to 6 ms.
  None was lost.
- A new key in the zone of 50,000 records was ready after 16 seconds, and took the process to 130 MiB.
- The reverse zone with NSEC3 does not fit in 256 MB together with what its edits need, so it is refused: see below.
- With 16 clients in the same container, over UDP, the server answered 99,000 queries in a second without `DO` and 89,000
  with it.

### When the memory is not enough

The system ends a process that takes more memory than its container, or its machine, has, and that would take every zone out
of service. So before the first signature of a zone, the server counts what the zone needs:

- 86 bytes for each signature, which are as many as the keys for each set and each record of the proof, and 24 for each
  record of the proof. During a change of key, or of the kind of proof, the zone needs both the old and the new ones;
- what an edit may take for a moment, when much of the zone changes and all of it is made again: some 400 bytes for each
  name, and the proof once more;
- what the other zones that are being signed will still take.

With what is already in use, that has to fit in five eighths of the memory of the container, or of the systemd unit, or of
the machine when neither has a limit. It is the same part that Go gets (see [accounts.md](accounts.md#cost-of-a-password)): the rest is
for the database, the files in cache and the network. `GOMEMLIMIT` counts when it is less than that.

What does not fit is refused, and nothing changes: enabling DNSSEC, a new key, the other kind of proof, or an edit that makes the
zone much larger. The error says how much is needed, how much is in use and the limit:

```
the signatures of the zone need more memory than the server has: they need 115 MiB, and the edits 54 MiB, with 37 MiB in use,
and the limit is of 160 MiB; give the server more memory or, in a zone of ip6.arpa, use NSEC, which takes much less than NSEC3
```

An edit that makes the zone smaller, or leaves its size as it is, is never refused for this. The zones that were signed
before may use a fifth more than the limit, for when the others have grown: so they are still signed after a restart. One
that does not fit even so is not signed, the log says why, and its answers are the ones of
[above](#while-a-zone-is-not-signed-as-it-should-be): `SERVFAIL` when a DS record may be at the registrar. The other zones go
on. The server tries again every minute, so that the zone is signed as soon as there is room. A change made in another server
of the group is always recorded here, and the zone goes on signed in the old way while the new one does not fit.

Two ways out: NSEC instead of NSEC3, in the zones under `ip6.arpa`, or more memory. A reverse zone of 50,000 addresses spread
at random needs a container of 384 MB with NSEC3, or 640 MB to change its key too. With NSEC, 256 MB is enough for both.

## Zone options, disabled records, and routing

- **Disabled zones and RRsets:** A zone marked `disabled` stops answering queries, rejects `AXFR`/`IXFR` transfers
  (`REFUSED` + `EDE NotAuthoritative`), pauses outgoing and incoming `DNS NOTIFY`, stops `Update Forwarding`, and
  pauses `secondary`/`secondary_catalog` synchronization and catalog member reconciliation without losing its records
  or history. Re-enabling the zone resumes normal answers, notifications, and transfers. Individual non-apex RRsets
  marked `disabled` (via API, web UI, MCP, or BIND/Technitium import) are excluded from DNS answers, DNSSEC signing,
  `NSEC`/`NSEC3` chains, and `AXFR` transfers. Apex `SOA` and `NS` records cannot be disabled.
- **Managed `ZONEMD` (RFC 8976):** When a Primary zone carries an apex `ZONEMD` RRset, the server automatically recomputes
  the digest whenever zone content or SOA serial changes (for unsigned zones in the store, and for signed zones in the
  DNSSEC signer over the full signed zone before signing `ZONEMD` last).
- **Weighted Round Robin:** Setting positive `weights` on an `A` or `AAAA` RRset compiles a weighted candidate
  pool (and pre-signs every candidate when DNSSEC is active). Each query picks one candidate proportionally to its weight.
- **Auto-PTR:** On reverse zones (`in-addr.arpa` / `ip6.arpa`), enabling `auto_ptr` dynamically synthesizes PTR
  answers from the queried address when no static record exists, returns authoritative `NODATA` for non-`PTR` queries and
  RFC 8020 empty non-terminals, and expands IPv6 addresses to 8 full 4-hex-digit groups. On DNSSEC-signed zones, dynamic
  answers and negative proofs are signed on the fly with RFC 4470 Minimally Covering NSEC (`D-0072`).
- **Zone Alias and Zone Template:** Setting `alias_of` mirrors another active (`disabled: false`) `primary` zone's
  records rewritten to the alias zone's origin while preserving the alias zone's apex `SOA`/`NS`. Setting `template`
  inherits default records from another active `primary` zone unless overridden locally; local records also take
  precedence for `CNAME` exclusivity (RFC 1034, section 3.6.2), so a local `CNAME` suppresses non-DNSSEC template
  defaults at the same name and any local non-DNSSEC record suppresses a template `CNAME` at that name. Edits to a
  shared target or template zone are not blocked by conflicts introduced in dependent zones: those problems are
  recorded as warnings on the dependent zone and filtered out of the edited zone's API and MCP responses. Setting
  either option via `PUT /api/v1/zones/{zone}/options` requires read access to the target zone and every zone reached
  transitively through its `alias_of`/`template` chain (`404 not_found` when out of scope or missing, without revealing
  zone existence or cycles), and `catalog`, `secondary`, `secondary_catalog`, or `disabled` targets are refused. If a
  target zone is later disabled, deleted, or changed away from `primary`, dependent alias and template zones
  immediately stop materializing its records and fall back to their own records. Cycles and combining both on the same
  zone are refused.
- **Automatic `SVCB`/`HTTPS` hints, `sync_ptr`, and expiration:** Setting `auto_hints: true` on `SVCB`/`HTTPS` keeps
  `ipv4hint`/`ipv6hint` synchronized with sibling `A`/`AAAA` RRsets. Passing `sync_ptr: true` on `A`/`AAAA` edits
  maintains matching `PTR` records in active (`disabled: false`), non-alias hosted `primary` reverse zones: reverse
  zones outside the caller's scope are silently skipped without reading or modifying them (indistinguishable from an
  unhosted reverse zone), while a caller that can see the reverse zone without edit permission receives `403 forbidden`
  before any existing `PTR` record is inspected.
  RRsets with `expires_at` are purged automatically every 60 seconds via synchronized batches recorded in history.

## Record Groups composition and precedence

Reusable **Record Groups** allow multiple `primary` zones (and named views) to share modular record profiles without
duplicating RRsets in storage or performing group lookups on the DNS query hot path. Up to `32` Record Groups may be
attached in explicit priority order to each primary zone and to each named view; group names match
`^[a-z0-9][a-z0-9_-]{0,62}$`.

### Owners, relative names, and placeholders

- **Relative owners:** Every RRset in a Record Group uses a relative owner name without a trailing dot (`@` for the
  linked zone apex, `www`, `_dmarc`, `*`, `*.sub`, etc.). `SOA` and non-editable types (DNSSEC-generated, meta, and
  obsolete types) are refused; apex `NS` (`@`) requires `allow_apex_ns: true` on the group. Group RRsets are validated
  at write time against the synthetic RFC 2606 origin `example.invalid.`.
- **Relative and absolute DNS targets:** In DNS name fields (`CNAME`, `MX`, `SRV`, `PTR`, `NS`, `DNAME`, `SVCB`,
  `HTTPS`, `NAPTR`, `KX`, `AFSDB`, `RP`), names without a trailing dot (including `@`) resolve against each linked zone
  origin, while names ending in `.` remain absolute.
- **Zone placeholders:** In text-bearing record values (`TXT`, `CAA`, `URI`, `RESINFO`, and `SVCB`/`HTTPS` parameters),
  `{{zone}}` expands to the linked zone name in lowercase without the trailing dot (for example `cliente1.com`), and
  `{{zone_fqdn}}` expands to the lowercase FQDN with the trailing dot (`cliente1.com.`). Expansion runs in a single
  linear pass (no recursive re-expansion). Prefixing a placeholder with an odd number of backslashes suppresses
  expansion and consumes only the final backslash (`\{{zone}}` -> literal `{{zone}}`, `\\\{{zone}}` -> `\\{{zone}}`),
  while an even number preserves all backslashes for DNS string decoding and expands the placeholder (`\\{{zone}}` ->
  `\\cliente1.com`, which decodes to `\cliente1.com`).

### Precedence, merging, and conflict handling

Zones and views are pre-compiled in strict precedence order (highest to lowest):

1. Explicit RRsets of the named view (`view_own`), when compiling a named view.
2. Record Groups attached to the named view (`view_group`), in list order (index `0` beats index `1`).
3. Explicit RRsets of the zone (`zone_own`).
4. Record Groups attached to the zone (`zone_group`), in list order (index `0` beats index `1`).
5. Legacy `template` zone defaults (`template`).

Composition rules:

- **Default override (`merge: false`):** The highest-precedence active layer defining `(owner, type)` wins without
  duplication; lower definitions are marked `overridden` in composition entries for inspection (`include_inherited`)
  and atomic `detach?materialize=true`.
- **Explicit merge (`merge: true`):** Allowed on multi-value record types in a group (refused on singleton types
  `CNAME`, `DNAME`, and `SOA`). Incoming records are appended and deduplicated by canonical wire RDATA against the
  already accumulated higher-precedence RRset, keeping the highest-precedence TTL (RFC 2181, section 5.2). If merging
  exceeds the 32 KB RRset limit, excess records are omitted with a local `group_record_invalid` warning.
- **`override_groups: true` and `disabled: true`:** An explicit zone/view RRset with `override_groups: true` blocks
  even `merge: true` group RRsets for that `(owner, type)`. A disabled explicit RRset (`disabled: true`) is excluded
  from DNS answers; if `override_groups: true` is also set, it suppresses lower groups for that `(owner, type)` instead
  of falling back to them. Disabled groups and disabled group RRsets are skipped.
- **Weighted Round Robin (`weights`):** Merged `A`/`AAAA` RRsets retain aligned positive weights only when all
  contributing records declare valid positive weights (higher precedence wins the weight of duplicate addresses). If
  weighted and unweighted sets are combined, weighted routing is disabled for the merged RRset with a
  `group_weights_conflict` warning.
- **Bidirectional `CNAME` exclusivity (RFC 1034, section 3.6.2):** A higher-precedence `CNAME` suppresses incompatible
  non-DNSSEC records from lower layers at the same owner (`shadowed_by_cname`), and any higher-precedence non-DNSSEC
  record suppresses a lower-layer `CNAME` at that owner (`cname_conflict_suppressed`).
- **Dependent-zone isolation:** If placeholder expansion or owner resolution fails on a specific linked zone (for
  example, an expanded owner exceeding 255 wire bytes or a `TXT` string exceeding 255 bytes), only that RRset is
  omitted on that zone with a `group_record_invalid` warning without breaking the zone or blocking group edits.

## Dynamic `$GENERATE` rules and forward/reverse pairing

Primary zones (and named views) support up to `128` pre-compiled dynamic **`$GENERATE`** rules that synthesize
records on the DNS query hot path in $O(1)$ time without materializing large ranges into SQLite or zone memory
(`specs/023`, `D-0072`).

### Modes and syntax

- **BIND range mode (`mode: "range"`):** Accepts standard BIND syntax
  `$GENERATE start-stop[/step] lhs [ttl] [class] type rhs` (optional `IN` class, optional numeric or BIND-suffixed TTL
  such as `1h`/`30m`, editable record types excluding `SOA` and server-managed DNSSEC types). Supports `$`, `$$`
  (literal `$`), and `${offset,width,base}` with signed `offset`, zero-padded `width` (`0..32`), and bases `d` (decimal),
  `o` (octal), `x`/`X` (lowercase/uppercase hex), and `n`/`N` (dot-separated reverse IPv6 nibbles following BIND 9
  character-width semantics including dots: e.g. for `0x10`, width `0` -> `0.1`, width `4` -> `0.1.`, width `5` ->
  `0.1.0`, width `7` -> `0.1.0.0` for IPv6 `/112`, width `8` -> `0.1.0.0.` as in `${0,8,n}v6dot`; for `0x12ab`, both
  width `4` and width `7` produce `b.a.2.1`).
- **CIDR block mode (`mode: "cidr"`):** Covers arbitrary IPv4 (such as `/22`, `/16`) and IPv6 (such as `/48`, `/64`)
  prefixes for `PTR`, `A`, and `AAAA` synthesis using hostname templates with `{ip-dash}`, `{ip}`, `{ip-dot}`,
  `{ip-hex}`, `{oct1}`..`{oct4}`, and a configurable `separator` (default `-`).
- **Empty Non-Terminals (RFC 8020):** Any valid intermediate ancestor between the zone apex and generated leaf owners
  (both in `in-addr.arpa`/`ip6.arpa` nibble trees and multi-label forward templates) is recognized in $O(1)$ and
  answered with authoritative `NOERROR/NODATA` rather than `NXDOMAIN`.

### Bidirectional pairing (`linked_pair`) and explicit precedence

- **Automatic FCrDNS pairing:** A `PTR` rule in a reverse zone with `linked_pair: true` compiles a paired `A` (IPv4) or
  `AAAA` (IPv6) synthesizer on the linked forward zone, and an `A`/`AAAA` rule in a forward zone compiles a paired `PTR`
  synthesizer on the linked reverse zone. Templates whose inverse mapping cannot be extracted uniquely in $O(1)$
  (such as adjacent variable-width placeholders `${0,0,d}${0,0,d}` or CIDR templates omitting variable prefix octets)
  are allowed when `linked_pair: false` and refused when `linked_pair: true`.
- **Strict precedence without duplication:** Explicit records in the zone/view (including records inherited from Record
  Groups) always take precedence over `$GENERATE` rules (`override_mode: "rrtype"` by default, where an explicit `CNAME`
  suppresses all synthetic types and an explicit RRset suppresses the same synthetic type; or `override_mode: "owner"`,
  where any explicit record suppresses all synthesis at that owner). With `suppress_paired_override: true` (default),
  creating an explicit override on one side automatically suppresses the orphaned paired synthetic record on the
  complementary zone.
- **BIND import and export:** `ImportZone` recognizes `$GENERATE` (honoring active `$ORIGIN` and `$TTL`). By default
  (`generate_mode: "dynamic"`), directives are imported as dynamic rules without expanding records; `generate_mode:
  "expand"` materializes bounded ranges up to `max_expand` (default `4096`). BIND export emits native `$GENERATE`
  directives for `range` rules and structured comments (plus an equivalent directive when representable as a single-octet
  IPv4 range) for `cidr` rules.

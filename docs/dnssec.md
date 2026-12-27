# DNSSEC: keys, waits and renewal

How a zone gets DNSSEC, changes its key and leaves DNSSEC, and what the server does by itself meanwhile. What the answers
have, how long it takes to sign a zone and how much memory that needs are in [dns.md](dns.md#dnssec).

The names of the steps and of the actions below are the ones of the [API](api.md).

## Steps

| State | Step | Who | What |
|---|---|---|---|
| `unsigned` | | administrator | `enable` |
| `awaiting_ds` | `wait_zone_ttl` | the server | waits for the resolvers to forget the zone without signatures |
| | `publish_ds` | administrator | publishes the DS at the registrar, and then `confirm-ds` |
| `active` | | | nothing is missing |
| `rolling` | `wait_alg_sig` | the server | *(algorithm rollover only, RFC 6781 §4.1.4)* pre-signs the zone with the new algorithm before publishing its DNSKEY (`TTL_max + D_prop`) |
| | `wait_zone_ttl` | the server | waits for the resolvers to forget the zone without the new key (`max(TTL_max, TTL_DNSKEY) + D_prop`, or `TTL_DNSKEY + D_prop` in step 2 of algorithm rollover) |
| | `replace_ds` | administrator | replaces the DS at the registrar, and then `confirm-ds` |
| | `wait_ds_ttl` | the server | waits for the resolvers to forget the old DS (`TTL_DS + D_prop`), and then deletes the old key (or withdraws its DNSKEY in algorithm rollover) |
| | `wait_alg_retire` | the server | *(algorithm rollover only, RFC 6781 §4.1.4)* keeps old-algorithm signatures for `TTL_DNSKEY + D_prop` after withdrawing the old DNSKEY, then removes them |
| `disabling` | `remove_ds` | administrator | removes the DS at the registrar, and then `confirm-ds-removed` |
| | `wait_ds_ttl` | the server | waits for the resolvers to forget the DS, and then deletes the keys and the signatures |

- The server does not look at the registrar. What is confirmed is taken for true: confirm only what is already in the
  answers of the zone above.
- `cancel` gives up a change of key until the new DS is confirmed, and the end of DNSSEC until the removal of the DS is. If the new DS
  is already at the registrar, put the old one back before.
- The DS of a new key is only shown after `wait_zone_ttl`. Before that, a resolver could have the new DS and the old keys, and
  refuse the zone. Once shown, the server records that fact in its database: the DS stays visible across restarts, the wait
  does not start again, unsigned answers become `SERVFAIL`, and disabling still goes through `confirm-ds-removed` and
  `wait_ds_ttl`.
- In a zone with DNSSEC, records whose stored TTL is above 4 days are served and signed with a TTL of 4 days, without
  changing the stored value, and `warnings` says so.
- A zone holds at most 10 keys. At that limit, `roll-key` is omitted from `allowed_actions` and `warnings` explains why; on a
  standalone server, spare keys whose DS was never shown are deleted before 30 days to make room.
- The other kind of proof, NSEC or NSEC3, is prepared apart when the zone is large. The answers change to it at once, when all
  of it is ready.
- A step that ends by itself is in the history with the origin `server` and no account. The log has it too.

## Supported algorithms and DS digests

Each signed zone uses a single Combined Signing Key (CSK, `D-0014`). Both **SHA-256** (digest type `2`, RFC 4509) and
**SHA-384** (digest type `4`, RFC 6605) DS records are generated for every key.

| Code | Algorithm | RFC | Parameters |
|---|---|---|---|
| `13` | `ECDSAP256SHA256` *(default)* | 6605 | P-256 |
| `14` | `ECDSAP384SHA384` | 6605 | P-384 |
| `15` | `ED25519` | 8080 | Ed25519 |
| `16` | `ED448` | 8080 | Ed448 |
| `8` | `RSASHA256` | 5702 | `2048` *(default)*, `3072`, or `4096` bits |
| `10` | `RSASHA512` | 5702 | `2048` *(default)*, `3072`, or `4096` bits |

Obsolete algorithms under RFC 8624 (`1` RSAMD5, `5` RSASHA1, `7` RSASHA1-NSEC3-SHA1) and RSA keys below 2048 bits are
refused. Pass `algorithm` (and `key_bits` for RSA) to `enable` or `roll-key`. Rolling to a different algorithm runs the
five-step conservative Algorithm Rollover procedure (RFC 6781 §4.1.4) with formal RFC 7583 windows including propagation
delay `D_prop` (minimum 60 seconds).

## With the API

Read the state, and send its `version` with each action. Only an administrator, or a token of one with that role, takes a
step; whoever sees the zone reads its state.

```sh
curl -H "Authorization: Bearer $UDNS_TOKEN" https://ns1.example.net/api/v1/zones/example.com/dnssec
curl -X POST https://ns1.example.net/api/v1/zones/example.com/dnssec/enable \
  -H "Authorization: Bearer $UDNS_TOKEN" -H 'Content-Type: application/json' \
  -H 'If-Match: "019c14182c00000000a1b2c3d4e5f607"' -d '{"denial": "nsec3"}'
```

| Field | What it has |
|---|---|
| `next_step` | what is missing, as in the table above |
| `wait_until` | when the wait ends. `null` without one, and while the zone is still being signed with the new key: the wait begins after that |
| `allowed_actions` | the actions that apply now |
| `ds` | the DS for the registrar, whole in `record`. In a change of key, `new` takes the place of `current` |
| `keys` | every key, with its public part in `dnskey` for the registrars that ask for it. The private part is never shown |
| `denial`, `next_denial` | the kind of proof in the answers, and the one that is being prepared |
| `warnings` | why the answers do not have the zone signed as it should be, and a kind of proof that is not the best one |

- An action that does not apply is refused with `dnssec_wrong_state`. One that applies after a wait is refused with
  `dnssec_waiting`, and `available_at` says when.
- `disable` alone never takes the signatures away, however long it has been. They go away after `confirm-ds-removed` and its
  wait. **If the DS is still at the registrar then, whoever checks DNSSEC loses the zone.**
- Without `denial`, `enable` uses NSEC3. In a zone of `ip6.arpa`, choose NSEC: NSEC3 takes many times its memory there
  ([how much](dns.md#time-and-memory)), and a warning says so.
- The zone, its keys and its DS are the same in every server, but each one has [waits](#waits) of its own. Confirm a DS in the
  server whose `ds` you copied.
- If the private part of a key with a DS is permanently lost in every server, `confirm-ds` and `confirm-ds-removed` refuse
  with `secret_missing` (or `dnssec_waiting` while a key roll cannot finish signing) so the server never drops a key that
  only arrived late. Once an administrator has verified that the DS was replaced or removed at the registrar, sending
  `"lost_private": true` in the body of `confirm-ds` or `confirm-ds-removed` lets the zone recover and leave the lost key
  behind. During an algorithm rollover (or when a different-algorithm spare key also has a lost private part), discarded
  keys complete retirement after `wait_ds_ttl` without waiting for `wait_alg_retire` because no server can sign with them
  any longer. **Only use `lost_private: true` after the registrar change is live, or validating resolvers will refuse the zone.**

## Waits

| Wait | How long |
|---|---|
| `wait_zone_ttl` | the largest TTL of the zone or, if that is more, what is left of the TTL of a set that was changed or deleted before |
| `wait_ds_ttl` | the TTL of the DS, which the administrator gives in seconds with the confirmation. Without it, 24 hours. At the end of DNSSEC, the TTL of the DNSKEY records (the one of the SOA) more |

Too short a wait takes the zone away from everyone who checks DNSSEC, so the waits are strict:

- **Each server counts its own,** from when its answers actually changed — when they have the new key, when a lowered TTL
  reaches its answers, or, for the DS, when it knew of the confirmation. A zone that takes minutes to sign, is out of memory,
  or receives an older batch from another server begins to count only after its own answers change. If the answers lose their
  signatures before the DS has been shown, as they may after a restart, the wait begins again.
- **The clock of the system does not matter.** The server counts the time that passes while it runs. A clock that is put
  right, or wrong, neither shortens a wait nor makes it longer.
- **A restart does not begin a wait again.** The time that was counted is kept in the database every minute and when the
  server stops. The time while the server is stopped does not count.
- **In a P2P group, algorithm rollover waits across every server and every view.** Step 1→2 waits for all peers to sign
  the default zone and all named views with the new algorithm for `TTL_max + D_prop`; Step 2→3 waits for all peers to
  publish the new key in the served apex `DNSKEY` RRset of every view for `TTL_DNSKEY + D_prop` before showing the new DS
  or allowing `confirm-ds`; and Step 4→5 waits for all peers (synchronized past the DS removal batch) to withdraw the old
  key from the served apex `DNSKEY` RRset of every view for `TTL_DNSKEY + D_prop` before deleting the old key. Peer
  tracking pauses across disconnects and resets if publication state changes. During a rolling upgrade where a peer runs
  an older minor release that does not report published `DNSKEY` records yet, Step 2→3 and Step 4→5 pause safely with an
  operational warning until every peer is upgraded.
- **The end of DNSSEC waits for the two TTLs, one after the other.** A resolver that checks the DNSKEY records with the DS, a
  moment before that one is gone, goes on asking for signatures until the DNSKEY records are gone too.
- The TTL of the DS is the one that the zone above gives, and not one of yours. `dig DS example.com` at a server of the zone above shows
  it.

To end a change sooner, lower the TTLs of the zone, wait for the old ones to pass, and begin then. Lowering them
after the beginning does nothing.

## Keys that are of no use

A change of key that was given up leaves its key as a spare one, and so do two changes that two servers begin at the same
time. It may be at the registrar without anybody having said so, and therefore:

- it signs for the greater of 24 hours and the last known DS TTL of the zone, and stays in the DNSKEY records after that;
- it is deleted 30 days later (or once its signing period ends, if longer), by the server, or at the end of the next change
  of key. On a standalone server at the 10-key limit, spare keys whose DS was never shown are deleted earlier;
- a key whose DS was confirmed is never deleted before the removal, or the replacement, of that DS is confirmed and its
  wait has passed.

Because the server does not query the registrar or the parent zone, it cannot know a DS TTL higher than 24 hours unless an
earlier confirmation supplied `ds_ttl`. If the parent zone uses a DS TTL longer than 24 hours, pass `ds_ttl` when confirming
a DS so later canceled key rolls keep signing with the spare key for at least that long.

## Renewal of the signatures

A signature is good for 14 days. The server makes a new one 7 days before the end, without anybody asking and without the
other servers. The signatures of all the zones end together after a start, so the renewal is spread over 2 days: parts of a
zone, the ones that end first before the others. From then on they end in as much time.

After a start, all the signatures are new, and they are made before the first answer, as
[dns.md](dns.md#while-a-zone-is-not-signed-as-it-should-be) says. When a signature has less than 4 days left, as when the machine was
suspended or the clock jumped, the server no longer waits: it makes one part after another, and leaves half of the
processor to the rest.

A zone that cannot be signed as it is now, such as for lack of memory for a new key, goes on being renewed in the old way.

Measured in a container with 1 CPU, on an Apple M2 busy with other work (a load between 40 and 90 for 8 processors), with a
query every millisecond:

| | Renewal, spread | Renewal that cannot wait |
|---|---|---|
| 4 zones of 50,000 addresses, 400,000 signatures, 256 MB | 400 signatures every 3 minutes | 1,250 a second, 5 minutes for all |
| A query, meanwhile: median, 99%, worst | 0.9 ms, 41 ms, 129 ms | 1.3 ms, 41 ms, 131 ms |
| The same with nothing to renew | 0.5 ms, 6 ms, 43 ms | |
| An edit, meanwhile: median, worst | | 0.26 s, 2.6 s |

A step of the renewal makes at most 2,500 signatures, and the edits of the server wait for it. The queries do not.

## The clock of the server

The signatures have dates in them. With a clock that is more than an hour behind or 14 days ahead, the resolvers refuse all of
them, and the server cannot know it for sure. It compares its clock with the last change in the database and with the date of
the program, when it starts and every hour, and says in the log:

| Message | Level | Reason |
|---|---|---|
| `the clock of this server is behind what it already knows` | error | it is more than 25 hours before one of them. It was also told if the clock was ahead when that change was made |
| `the clock of this server is more than a year after its last change` | warn | it may be wrong, or nothing changed for a year |
| `the clock of the system jumped` | warn | it moved more than a minute by itself, and the signatures that need it are made again |

Use a time service, such as `chrony` or `systemd-timesyncd`, and let the server start after the clock is right.

## Managed ZONEMD, Weighted Round Robin, and Auto-PTR

- **Managed `ZONEMD` (RFC 8976):** When a signed Primary zone contains an apex `ZONEMD` record, the signer computes the
  digest over the complete signed zone (`DNSKEY`, `NSEC`/`NSEC3`, `NSEC3PARAM`, and all non-`ZONEMD` `RRSIG`s) and signs
  the updated `ZONEMD` RRset last so downstream secondaries validating `ZONEMD` (`zonemd_validation: enforce`) accept the
  signed zone across both initial transfers and signature renewals.
- **Weighted Round Robin:** Every single-record candidate of a weighted `A` or `AAAA` RRset is pre-signed and
  renewed alongside the zone's normal signatures. Query responses pick one candidate and emit its pre-signed `RRSIG`
  without on-the-fly signing.
- **Disabled records:** RRsets marked `disabled` are excluded from the signed zone, from the `NSEC`/`NSEC3` chain, and
  from `AXFR` transfers.
- **Auto-PTR mutual exclusion:** Dynamic `Auto-PTR` synthesis is restricted to unsigned reverse zones (`in-addr.arpa` /
  `ip6.arpa`). Enabling DNSSEC on a zone with `auto_ptr` enabled, or enabling `auto_ptr` on a signed zone, is refused.

## What to watch

- [Metrics](metrics.md#dnssec): `udns_dnssec_signatures_left_seconds` stays above 4 days in a server that is well. Below that, something
  keeps a zone from being signed, and the log says what.
- `udns_dnssec_steps` with `publish_ds`, `replace_ds` or `remove_ds` is something that waits for a person.

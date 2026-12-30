# Synchronization

Every server in a `udns-server` group is independent and holds a complete copy of all zones, records, reusable record
groups, accounts, permissions, tokens, DNSSEC keys, TSIG keys and history. All servers connect to all other servers in a
full mesh and accept edits locally without forwarding to a primary node.

## Group formation

1. Generate a shared group secret (64 hex characters, at least 32 characters required):

   ```sh
   udns-server group secret
   ```

   Store it in a file readable only by the service user (`0600`) and point `sync.group_secret_file` (or
   `UDNS_SYNC_GROUP_SECRET_FILE`) to it.

2. Start the **first server** with `sync.new_group: true`, `sync.group_secret`, `sync.advertise`, and the initial
   administrator (`admin.username` and `admin.password`):

   ```yaml
   server:
     name: ns1.example.net
   sync:
     listen: ":2054"
     advertise:
       - "198.51.100.11:2054"
     new_group: true
     group_secret_file: /etc/udns/server/group.secret
   ```

   The first server draws a random 16-byte group identity, persists it, marks its initial copy complete, and registers
   itself in the synchronized server list. Leaving `sync.new_group: true` enabled on later starts has no effect once the
   group identity exists.

3. Start **each additional server** with `sync.new_group: false` (the default), the same `sync.group_secret`, its own
   `sync.advertise`, and `sync.peers` listing at least one existing server:

   ```yaml
   server:
     name: ns2.example.net
   sync:
     listen: ":2054"
     advertise:
       - "198.51.100.12:2054"
     peers:
       - "198.51.100.11:2054"
     group_secret_file: /etc/udns/server/group.secret
   ```

   A joining server starts in the **`waiting`** state until it completes its first full copy from an existing member:
   - DNS queries receive `SERVFAIL`, so resolvers ask other servers in the group.
   - `/readyz` responds `503 not ready` and `udns_ready` is `0`.
   - The HTTP API responds `503` (`not_ready`).
   - `/healthz` responds `200 ok`.

   If a joining server restarts before finishing its first copy, it remains in `waiting` on the next start (even if
   partial data was already written) until a full copy completes and `first_copy_done` is persisted. Once finished, all
   checks flip to ready together, the server registers itself in the group list, and all peers connect to each other in
   a full mesh.

   A server carrying data from a different group identity is always rejected.

## Network and security

- **Port:** TCP `2054` by default (`sync.listen`). Restrict this port in your firewall so only other servers in the
  group can reach it.
- **Addresses:** Use IP addresses (`host:port`) in `sync.advertise` and `sync.peers` in production so synchronization
  does not depend on DNS hosted by the group itself.
- **Transport:** TLS 1.3 with an ephemeral self-signed certificate generated per process. Trust comes from the shared
  group secret, never from the certificate or any CA.
- **Mutual authentication:** Immediately after the TLS 1.3 handshake, both sides derive keying material from the TLS
  session exporter and exchange an HMAC-SHA-256 over that exported session material and their connection role
  (`client` or `server`). No protocol message is accepted before authentication succeeds, preventing replay across
  sessions and man-in-the-middle interception.
- **Simultaneous connections:** When two servers connect to each other at the same time, the connection initiated by the
  server with the lower server identity is kept and the duplicate is closed.
- **Keepalive and reconnect:** Pings run every 5 seconds; a silent connection is dropped after 15 seconds. Failed
  connections retry starting at 1 second and backing off exponentially up to 30 seconds with random jitter. Exponential
  backoff is preserved when a connection fails due to a protocol error, snapshot failure, or server removal, and resets
  only after a healthy connection makes real progress.
- **Private material in transit:** DNSSEC private keys and TSIG secrets travel decrypted inside the authenticated TLS
  1.3 tunnel and are re-encrypted at rest by each server using its own local `master.key`.

## Rotating the group secret without downtime

You can rotate `sync.group_secret` across a live group without restarting any server or interrupting DNS and
synchronization (reconnections complete well within 5 seconds):

1. Generate the new secret:

   ```sh
   udns-server group secret
   ```

2. On **every server**, update the configuration (or secret files) so that `sync.group_secret` holds the new secret and
   `sync.group_secret_previous` holds the old secret, then send `SIGHUP`:

   ```yaml
   sync:
     group_secret_file: /etc/udns/server/group.secret.new
     group_secret_previous_file: /etc/udns/server/group.secret.old
   ```

   ```sh
   kill -HUP "$(pidof udns-server)"
   # or with systemd:
   systemctl reload udns-server
   ```

   While both secrets are configured, each server accepts connections authenticated with either the current or the
   previous secret and logs `sync group secrets reloaded` (without ever writing any secret value).

3. Confirm that every server reports `synchronized` in `GET /api/v1/status`, `GET /api/v1/servers`, or `/metrics`.

4. On **every server**, remove `sync.group_secret_previous` (and delete the old secret file) and send `SIGHUP` again.
   Any connection still authenticated with the retired secret is closed immediately and re-establishes with the new
   secret.

Note that `SIGHUP` reloads the secret values while synchronization is already running; enabling or disabling
synchronization for the first time still requires a restart.

## Server states

| State | Meaning | Blocks DNS or edits? |
|---|---|---|
| `waiting` | Initial full copy has not completed yet | Yes (`SERVFAIL`, `/readyz` 503, API `not_ready`) |
| `synchronized` | Summary matches every other server in the group | No |
| `delayed` | Connected to all peers, with batches pending to send or receive | No |
| `partial` | Connected to only a subset of the servers in the group | No |
| `isolated` | Connected to no peer in a multi-server group | No |

Only `waiting` prevents answering DNS queries or accepting edits. An `isolated` or `partial` server keeps answering DNS
and accepting edits locally and reconciles automatically once connectivity returns.

## Data exchange and reconciliation

- Every edit produces a batch identified by `(origin_server_id, sequence)`. Each server maintains a **summary** mapping
  each origin to the highest contiguous sequence received without gaps.
- On connect, peers exchange summaries (`have`) and stream every missing batch in per-origin order, including batches
  originated by third peers. New local batches are pushed immediately to all connected peers.
- If old batches required by a lagging peer were already pruned, the peer receives a **full snapshot** (`snapshot`)
  carrying active items, zone RRsets, record group RRsets (`group_rrsets`), deleted-zone and deleted-group history
  (`dropped_rrsets`, `dropped_group_rrsets`), tombstones, available history, creation versions (including
  `creations.group`), reserved competing versions and missing-secret markers. Editing a record group produces a single
  HLC batch that replicates once to every peer, where each server recompiles linked zones and named views locally from
  its in-memory dependency index. Snapshots stream chunk by chunk on both ends with O(1 chunk) memory:
  - On the sender, paginated SQLite export (bounded to at most 2 concurrent exports so read connections remain available
    for API, synchronization, and local edits) stages chunks into a private `0600` file under `data_dir/tmp/` encrypted
    per frame with an ephemeral in-memory AES-256-GCM key, releasing the SQLite read connection and WAL read transaction
    before streaming over TCP under outbound byte-budget backpressure (8 MiB per peer with dedicated control headroom).
  - On the receiver, incoming chunks are likewise staged in a private `0600` encrypted file under `data_dir/tmp/` before
    being imported in a single atomic SQLite transaction one chunk at a time.
  - On both ends, the ephemeral key is zeroed and the staging file is unlinked immediately on completion, error, or
    disconnect (and any orphaned crash leftovers are removed on the next startup), so plaintext secrets never touch disk.
  - If a snapshot fails or is rejected, the receiver logs an error and raises the `snapshot_failed` operational warning
    until a subsequent snapshot succeeds or the peer converges.
- **Conflict resolution:**
  1. For each item, the highest Hybrid Logical Clock (HLC) version wins.
  2. At each DNS name, if both `CNAME` and other record types are active, the highest version between the `CNAME` and
     the other types wins; the losing RRsets stay stored as `active: false` and automatically reactivate if the winner
     is deleted.
- **Forward-compatible items:** A batch received from a peer running a neighboring version is never rejected for record
  validation differences; an unaccepted item is stored, forwarded as received, marked inactive locally with a warning,
  and re-validated after upgrade.
- **Missing private parts:** If a batch was relayed through a server that no longer held a superseded secret, the
  receiving server still records the batch in its summary and asks peers to resend the secret in `have`. Items waiting
  for a private part do not block synchronization; they appear in `missing_secrets` (`GET /api/v1/status`),
  `udns_sync_missing_private_items` and `udns_sync_missing_private_reserved` (`/metrics`).

## Slow peers

Each peer connection has a bounded outbound queue (256 frames / 8 MiB aggregate bytes) and a bounded inbound apply queue
(8 MiB aggregate bytes). If a slow or stalled peer fills its outbound queue, the server closes that connection and
records `udns_sync_slow_peer_drops_total`. Local writes never block on remote peers; the slow peer catches up when it
reconnects.

## Removing a server

1. From **another** server in the group, delete the retired server through the API (`DELETE /api/v1/servers/{server}` with
   `If-Match`) or the web interface. A server refuses to remove itself (`409 own_server`).
2. Once the removal propagates, all remaining servers reject future connections from the removed server identity.
3. Because the removed server still knew `sync.group_secret`, rotate the group secret if the host may have been
   compromised.

## Version compatibility

During the `hello` handshake, each server advertises the protocol versions it supports (the current minor release and
the previous minor release). Upgrade one server at a time and wait until it returns to `synchronized` before upgrading
the next. If two peers share no compatible protocol version, the connection is closed with an `incompatible_version`
warning on both sides.

`have` messages also carry an additive `"published"` list reporting which DNSSEC keys are actually published in the
served apex `DNSKEY` RRset of each signed view (separately from `"served"`, which reports signing keys). This lets
multi-server groups coordinate RFC 6781 §4.1.4 algorithm rollover transitions (Step 2→3 publication and Step 4→5
withdrawal) safely across restarts, disconnects, and named views. Peers running the previous minor release ignore
`"published"` on receive and omit it on send; normal synchronization continues uninterrupted, while algorithm rollover
Step 2→3 and Step 4→5 transitions pause with an `incompatible_version` warning (and a DNSSEC status warning) until all
peers are upgraded.

Record group fields on the wire (`creations.group`, snapshot `group_rrsets` and `dropped_group_rrsets`,
`record_groups` in zone/view metadata, and `override_groups` in RRset metadata) and additive `tenant_id` fields on
zones and record groups are strictly additive and omitted when empty, preserving wire compatibility with peers running
the previous minor release during rolling upgrades.

Multi-tenant item kinds (`scoped-permission`, `group-permission`, `tenant`, and `tenant-member`) require wire protocol
version `3` (`D-0070`), and dynamic `$GENERATE` rules (`generate-rule`, specs/023, `D-0072`) require wire protocol
version `4` (`ProtocolVersion = 4`, `PreviousProtocolVersion = 3`, `MinProtocolVersion = 2`, `D-0034`). Each rule
replicates as a single compact HLC item (~200–500 bytes regardless of range or CIDR size), and each peer recompiles own
and `linked_pair` snapshots locally.

During rolling upgrades from `v0.17.0` (protocol `3`) to `v0.18.0` (protocol `4`) — as well as from `v0.15.0`
(protocol `2`) — synchronization operates safely without head-of-line blocking:

- All batches whose items are supported by the peer's negotiated protocol version (`BatchMinProtocolVersion(b) <= peerProtoVersion`)
  replicate immediately in both directions (for example, protocol-`2` DNS edits, `OpDelete` revocations of legacy
  `KindPermission`, and protocol-`3` multi-tenant items replicate uninterrupted to a protocol-`3` peer).
- Any batch containing a higher-protocol item (`BatchMinProtocolVersion(b) > peerProtoVersion`, such as `KindGenerateRule`
  on protocol `4` for a protocol-`3` peer, or multi-tenant kinds on protocol `3` for a protocol-`2` peer) is withheld for
  that origin without dropping the connection or recording `invalid_batches`, preserving `origin.have` contiguity and
  exposing an `incompatible_version` operational warning on that peer and in `GET /api/v1/status`.
- To prevent head-of-line blocking behind a withheld batch — including when compatible edits occur after a withheld
  batch or inside a mixed batch — the sender tracks the newest protocol-compatible per-origin version
  (`Store.ProtocolClocks` / `Store.ExportSnapshotForProtocolWithClocks`, excluding `item.newest` when filtering out
  content-bearing newer kinds like `KindGenerateRule` so pure higher-protocol writes never trigger redundant snapshots)
  and streams a single protocol-filtered snapshot whenever a held origin advances with protocol-compatible state, without
  looping on idle ticks or subsequent higher-protocol-only writes.
- Full snapshots sent to an older peer (`ExportSnapshotForProtocol` / `ExportSnapshotForProtocolWithClocks`) omit items,
  reserves, and batches above the peer's protocol version while preserving compatible tombstones (such as `KindPermission`
  deletions for fail-closed v2→v3 upgrades). `Received[origin]` is capped below the first withheld sequence — or to `0`
  whenever any withheld item or reserve no longer has its specific batch row in `batch` (including after partial retention
  pruning) — so an upgraded peer never loses withheld state permanently.
- As soon as the peer is upgraded and negotiates the current protocol version (`4`), the `incompatible_version` warning
  clears automatically and all withheld items and batches replicate (or trigger a full snapshot when earlier batches were
  pruned) until full convergence.

## Limits

- Maximum synchronization frame size: 4 MB (JSON UTF-8 with 4-byte length prefix).
- Maximum P2P snapshot stream safety cap (disk-staged): 65,536 chunks / 4 GiB.
- Maximum edit batch size: 1,000 items or 1 MB.
- Batch and tombstone retention: kept until every server in the group confirms them, for at least `retention.sync_min`
  (default `7d`).

## Diagnostics and metrics

Inspect synchronization health through:

- **`GET /api/v1/status`** — local `state`, `peers_total`, `peers_connected`, `pending_batches`, `missing_secrets`, and
  warnings (`clock_skew`, `incompatible_version`, `duplicate_identity`, `snapshot_failed`).
- **`GET /api/v1/servers`** — per-server membership, `connected`, `state`, `last_confirmed_at`, `pending_batches`,
  `lag_ms`, and per-peer warnings.
- **`/metrics`** (default `127.0.0.1:2055`) — Prometheus series under `udns_sync_*`:
  - `udns_sync_state{state}`
  - `udns_sync_peers`, `udns_sync_peers_connected`, `udns_sync_pending_batches`
  - `udns_sync_batches_sent_total`, `udns_sync_batches_received_total`
  - `udns_sync_snapshots_sent_total`, `udns_sync_snapshots_received_total`
  - `udns_sync_auth_failures_total`, `udns_sync_slow_peer_drops_total`
  - `udns_sync_invalid_batches_total`, `udns_sync_duplicate_identities_total`
  - `udns_sync_missing_private_items`, `udns_sync_missing_private_reserved`
  - `udns_sync_peer_connected{peer_id,peer}`, `udns_sync_peer_pending_batches{peer_id,peer}`
  - `udns_sync_peer_lag_seconds{peer_id,peer}`, `udns_sync_peer_last_confirmed_timestamp_seconds{peer_id,peer}`

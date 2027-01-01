# Metrics and health

Each server answers three paths on the `metrics.listen` address (`127.0.0.1:2055` by default):

| Path | Answer |
|---|---|
| `/healthz` | `200 ok` while the process is running |
| `/readyz` | `200 ready` when the server is ready to answer, `503 not ready` otherwise |
| `/metrics` | metrics in the Prometheus text format |

Only `GET` and `HEAD` are accepted; other methods get `405`, and other paths `404`. The endpoint has no
authentication: keep it on the loopback address, or restrict it in the firewall. The server warns at start when
`metrics.listen` is reachable from other machines. An empty `metrics.listen` turns the HTTP metrics and health endpoint
off; `udns-server healthcheck` still works because it queries `<data_dir>/udns.sock` first and falls back to `/readyz`
on `metrics.listen` only when the local socket is unavailable.

The server is ready once the zones are in memory and its ports are open, and stops being ready as soon as it begins to
shut down. The endpoint itself opens first, so that both paths answer while the zones are read and signed.

A server that waits for the first copy of the data of its group (`sync.peers`, without data and without `sync.new_group`)
is not ready: `/readyz` answers 503, `udns_ready` is 0, every DNS query of a zone gets `SERVFAIL`, so that the resolver asks
another server, and the API answers `not_ready`. All of them change together when the copy is complete. `/healthz` answers
200 meanwhile. A server that already has data does not wait: it is ready also when it reaches no other server.

After a disk error, the database may refuse every change until the server restarts ([Storage](storage.md#durability)).
DNS queries are still answered from memory, so the server is still ready, with the code 200, and the answer of `/readyz`
has one more line:

```text
ready
writes stopped: the database accepts no changes until the server restarts; see the service log
```

A restart by itself helps only when the disk is good again, so `healthcheck` passes in this state: watch
`udns_database_writes_stopped`.

`udns-server healthcheck` asks `/readyz` (over `<data_dir>/udns.sock` first, falling back to `metrics.listen`) and exits with 0 or 1; see [Command line](cli.md#healthcheck).

## Scraping

```yaml
scrape_configs:
  - job_name: udns
    static_configs:
      - targets: ["127.0.0.1:2055"]
```

## Metrics

Every name starts with `udns_`. Counters end in `_total` and only grow while the process runs. Label values are
always valid UTF-8, as the format requires: each byte that is not, such as in a value taken from an error, is shown
as U+FFFD (`�`).

### Process

| Metric | Type | Content |
|---|---|---|
| `udns_build_info{version,commit,go}` | gauge | always 1; the labels identify the binary |
| `udns_ready` | gauge | 1 when `/readyz` answers ready, 0 otherwise |
| `udns_database_writes_stopped` | gauge | 1 when the database refuses every change until the server restarts, 0 otherwise |
| `udns_process_start_time_seconds` | gauge | start time, in seconds since the Unix epoch |
| `udns_process_cpu_seconds_total` | counter | user and system CPU time, in seconds |
| `udns_process_resident_memory_bytes` | gauge | resident memory, in bytes (Linux only) |
| `udns_process_open_fds` | gauge | open file descriptors (Linux only) |
| `udns_process_max_fds` | gauge | limit of open file descriptors |
| `udns_go_goroutines` | gauge | goroutines |
| `udns_go_memory_bytes` | gauge | memory mapped by the Go runtime, in bytes |
| `udns_go_heap_objects_bytes` | gauge | memory of live and not yet freed heap objects, in bytes |
| `udns_go_gc_cycles_total` | counter | completed garbage collection cycles |

### DNS service

[DNS protocol](dns.md#limits-against-abuse) and [DoT and DoH](dot-doh.md) describe the limits that these metrics count.
They are absent only when `dns.listen`, `dot.listen`, `doq.listen` and `doh.enabled` are all off.

| Metric | Type | Content |
|---|---|---|
| `udns_dns_tcp_connections` | gauge | open TCP, DoT and DoQ connections |
| `udns_dns_tcp_connections_refused_total` | counter | TCP, DoT and DoQ connections closed at once, because their source had too many |
| `udns_dns_tcp_connections_evicted_total` | counter | TCP, DoT and DoQ connections closed to make room for another one, or for its memory |
| `udns_dns_limited_answers_total{action}` | counter | answers above the limits for a network: `truncated`, sent over UDP without records and with `TC`, or `dropped`, not sent (UDP, TCP UPDATE, DoT, DoH and DoQ) |
| `udns_dns_answers_total{transport,type,rcode}` | counter | answers sent, by transport (`udp`, `tcp`, `dot`, `doh`, `doh-h3` or `doq`), type of the question and response code |
| `udns_dns_answer_seconds{transport}` | histogram | time to answer, in seconds, by transport (`udp`, `tcp`, `dot`, `doh`, `doh-h3` and `doq`) |
| `udns_answers_without_aa_total` | counter | DNS answers sent without the Authoritative Answer (`AA`) bit, such as delegations/referrals |
| `udns_responses_truncated_total` | counter | DNS responses sent with the Truncated (`TC`) bit set |
| `udns_socket_rx_errors_total` | counter | errors receiving DNS packets on network sockets |
| `udns_socket_tx_errors_total` | counter | errors transmitting DNS responses on network sockets |
| `udns_zone_memory_bytes` | gauge | consolidated estimated memory in bytes used by served zones, including DNSSEC signatures, denial chains, and on-the-fly DNSSEC LRU caches |

[DNS protocol](dns.md#counts-and-times-of-the-answers) says what counts, and what the times include. A combination of
`transport`, `type` and `rcode` that never happened is absent from `udns_dns_answers_total`, while
`udns_dns_answer_seconds` normally emits all six transports (`udp`, `tcp`, `dot`, `doh`, `doh-h3` and `doq`). Setting
`metrics.inhibit_zero: true` (`UDNS_METRICS_INHIBIT_ZERO=true`) omits zero-valued series for unused transports and zero
operational counters to reduce Prometheus cardinality. The part of the answers over
UDP that took up to 5 ms in the last 5 minutes:

```text
rate(udns_dns_answer_seconds_bucket{transport="udp",le="0.005"}[5m])
  / ignoring(le) rate(udns_dns_answer_seconds_count{transport="udp"}[5m])
```

### HTTP service

`service` is `http`, `http-unix` or `https`, for the ones in use. [API](api.md#limits) has the limits of connections.

| Metric | Type | Content |
|---|---|---|
| `udns_http_answers_total{status}` | counter | answers of the API, by HTTP status |
| `udns_http_connections{service}` | gauge | open connections |
| `udns_http_connections_refused_total{service}` | counter | connections closed at once, because there were too many |
| `udns_http_connections_evicted_total{service}` | counter | quiet connections closed to make room for another one |
| `udns_https_certificate_expiry_timestamp_seconds` | gauge | end of the server TLS certificate in use, in seconds since the Unix epoch; absent when neither HTTPS, DoT nor DoQ uses a certificate |

### TLS certificate

These metrics report the health and expiration of the server's shared TLS certificate (used by HTTPS, DoT and/or DoQ),
whether loaded from files or managed through ACME.

| Metric | Type | Content |
|---|---|---|
| `udns_tls_cert_not_after_timestamp_seconds` | gauge | expiration time of the active TLS certificate, in seconds since the Unix epoch; absent when no certificate is loaded |
| `udns_tls_cert_renewal_failing` | gauge | 1 when the latest ACME renewal or file reload failed (while keeping the active certificate in use), 0 otherwise; absent when no TLS certificate provider is configured |

### Edits and conflicts

`source` is `web`, `api`, `mcp`, `dns-update`, `cli` or `server`.

| Metric | Type | Content |
|---|---|---|
| `udns_edits_total{source}` | counter | committed zone and record edits, by origin |
| `udns_conflicts_total` | counter | version conflicts encountered while saving or reconciling edits |
| `udns_inactive_rrsets` | gauge | record sets currently kept inactive due to conflicting records |

### DNSSEC

[DNSSEC](dns.md#dnssec) says when a zone is in each state.

| Metric | Type | Content |
|---|---|---|
| `udns_dnssec_zones{state}` | gauge | zones with DNSSEC, by what their answers are made from: `signed`, the zone as it is; `outdated`, the zone as it was signed before its last change; `unsigned`, the zone without signatures; `withheld`, nothing, and the answers are `SERVFAIL` |
| `udns_dnssec_steps{step}` | gauge | zones with DNSSEC, by [what is missing](dnssec.md#steps) for their next state: `none`; `publish_ds`, `replace_ds` and `remove_ds`, which somebody does at the registrar; `wait_alg_sig`, `wait_zone_ttl`, `wait_ds_ttl` and `wait_alg_retire`, which end by themselves |
| `udns_dnssec_longest_wait_seconds` | gauge | time left of the longest of these waits, or zero |
| `udns_dnssec_signatures_made_total` | counter | signatures made since the start, for edits, renewals and changes of keys |
| `udns_dnssec_dynamic_signatures_total` | counter | on-the-fly DNSSEC signatures created for dynamic synthesis (`$GENERATE` and `Auto-PTR`) and RFC 4470 proofs |
| `udns_dnssec_dynamic_cache_hits_total` | counter | cache hits served from the on-the-fly DNSSEC LRU cache without consuming signing quota |
| `udns_dnssec_dynamic_limited_total` | counter | on-the-fly DNSSEC signing operations rejected by the global or per-network rate limiter |
| `udns_dnssec_expired_zones` | gauge | zones with a signature in their answers that is out of its time |
| `udns_dnssec_pending_signatures` | gauge | signatures still to be made of the zones that take long to sign |
| `udns_dnssec_signatures_left_seconds` | gauge | for how long every signature in the answers is still valid, up to 14 days; absent when no zone is signed |

Watch for `udns_dnssec_expired_zones` and the `withheld` zones above zero: resolvers that check DNSSEC do not get an
answer that they accept. `outdated` and `unsigned` are expected for some seconds, or a few minutes in a large zone,
after a change that takes long to sign.

### Synchronization

These metrics are present when [synchronization](sync.md) is active (`sync.group_secret` is set). `state` is `waiting`,
`synchronized`, `delayed`, `partial` or `isolated`. Per-peer metrics carry `peer_id` (hex server identity) and `peer`
(server name).

| Metric | Type | Content |
|---|---|---|
| `udns_sync_state{state}` | gauge | synchronization state of this server (1 for the active state, 0 for the others) |
| `udns_sync_peers` | gauge | other servers known in the group |
| `udns_sync_peers_connected` | gauge | other servers currently connected |
| `udns_sync_pending_batches` | gauge | batches waiting to be sent to or received from connected peers |
| `udns_sync_batches_sent_total` | counter | synchronization batches sent to peers |
| `udns_sync_batches_received_total` | counter | synchronization batches received from peers |
| `udns_sync_snapshots_sent_total` | counter | full snapshots sent to peers |
| `udns_sync_snapshots_received_total` | counter | full snapshots received from peers |
| `udns_sync_auth_failures_total` | counter | synchronization connections rejected during authentication |
| `udns_sync_slow_peer_drops_total` | counter | synchronization connections closed because the peer outbound queue filled |
| `udns_sync_invalid_batches_total` | counter | synchronization batches rejected because their structure was invalid |
| `udns_sync_duplicate_identities_total` | counter | detections of another server using this server identity |
| `udns_sync_missing_private_items` | gauge | active items waiting for their private part from another server |
| `udns_sync_missing_private_reserved` | gauge | reserved items waiting for their private part from another server |
| `udns_sync_peer_connected{peer_id,peer}` | gauge | whether a peer is currently connected (1) or not (0) |
| `udns_sync_peer_pending_batches{peer_id,peer}` | gauge | batches pending to send to or receive from each peer |
| `udns_sync_peer_lag_seconds{peer_id,peer}` | gauge | measured synchronization lag to each peer, in seconds; absent until measured |
| `udns_sync_peer_last_confirmed_timestamp_seconds{peer_id,peer}` | gauge | Unix timestamp of the last summary confirmation received from each peer; absent until confirmed |

### Logs

The queues and destinations are described in [Logging](logging.md). `queue` is `general` or `security`;
`destination` is `file`, `syslog`, `syslog-remote`, `stdout` or `dnstap`, for the destinations in use.

| Metric | Type | Content |
|---|---|---|
| `udns_log_queue_dropped_total{queue}` | counter | records dropped because the queue was full, or after shutdown began |
| `udns_log_queue_records{queue}` | gauge | records waiting in the queue |
| `udns_log_queue_capacity_records{queue}` | gauge | capacity of the queue |
| `udns_log_destination_written_total{destination}` | counter | records written |
| `udns_log_destination_dropped_total{destination}` | counter | records dropped because the destination queue was full, or because the shutdown limit passed |
| `udns_log_destination_failed_total{destination}` | counter | records lost because the destination failed or was unreachable |
| `udns_log_destination_queue_records{destination}` | gauge | records waiting in the destination queue |
| `udns_log_destination_queue_capacity_records{destination}` | gauge | capacity of the destination queue |

A growing `dropped` or `failed` count means that a destination is too slow or unreachable.

### Backups

`destination` is `local` or `s3`, for the configured backup destinations.

| Metric | Type | Content |
|---|---|---|
| `udns_backup_last_success_timestamp_seconds{destination}` | gauge | completion time of the last successful backup, in seconds since the Unix epoch; absent until a backup succeeds |
| `udns_backup_last_size_bytes{destination}` | gauge | size of the last successful backup, in bytes; absent until a backup succeeds |
| `udns_backup_failures_total{destination}` | counter | failed backup attempts, by destination |

### Zone transfers and Catalog Zones

See [Zone transfers, Secondary zones and Catalog Zones](transfers.md).

| Metric | Type | Content |
|---|---|---|
| `udns_xfr_out_total{protocol,type,result}` | counter | outbound zone transfers served (`protocol`: `tcp`, `xot`, `xoq`; `type`: `axfr`, `ixfr`; `result`: `ok`, `refused`, `error`) |
| `udns_xfr_in_total{protocol,type,result}` | counter | inbound zone transfers for Secondary zones (`result`: `ok`, `error`, `zonemd_error`) |
| `udns_notify_sent_total{result}` | counter | outbound DNS NOTIFY messages sent (`ok` or `error`) |
| `udns_secondary_expire_seconds` | gauge | shortest seconds remaining until local expiration across Secondary zones (aggregate gauge without per-zone labels; absent when no Secondary zones exist) |
| `udns_catalog_members` | gauge | total number of member zones tracked across Catalog Producer and Consumer zones (aggregate gauge without per-zone labels) |
| `udns_update_forwarded_total{result}` | counter | RFC 2136 DNS UPDATE messages forwarded from Secondary zones to external Primaries (`ok`, `refused`, `error`) |

### Zone certificates

See [Zone certificates and PQC managed keys](zone-certificates.md).

| Metric | Type | Content |
|---|---|---|
| `udns_zone_certificates_total{status}` | gauge | zone and record certificates by operational status (`active`, `waiting_delegation`, `issuing`, `renewing`, `caa_blocked`, `error`, `disabled`, `paused_record_deleted`) |
| `udns_zone_certificate_expiry_seconds` | gauge | shortest remaining seconds until expiration across active zone/record certificates (absent when none are active) |
| `udns_zone_certificate_issuance_total{profile,result}` | counter | certificate issuance and renewal outcomes per ACME profile (`success`, `delegation_waiting`, `caa_blocked`, `error`) |
| `udns_zone_certificate_delegation_checks_total{mode,result}` | counter | pre-issuance DNS delegation probes (`mode`: `iterative` or `resolvers`; `result`: `ok`, `not_delegated`, `error`) |
| `udns_zone_certificate_downloads_total{artifact,status}` | counter | certificate and managed-key artifact downloads by artifact name (`bundle`, `privkey.pem`, `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`, `SHA256SUMS`, `managed_key`) and HTTP status code (including `304`) |

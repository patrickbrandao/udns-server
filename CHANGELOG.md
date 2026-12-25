# Changelog

All notable changes to this project are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/). Versioning: [SemVer](https://semver.org/).

## [Unreleased]

## [0.13.0] - 2026-12-25

Phase **F17 (`D-0064`)**: pure-Go zero-dependency DNSTAP export (`fstrm` + Protobuf wire), optimized Prometheus
metrics (`metrics.inhibit_zero` + operational counters and zone memory gauge), operational CLI commands
(`zone check`, `zone mem`, `completion bash|zsh`), pure-Go `sd_notify` readiness integration for systemd
(`Type=notify`), and explicit in-memory secret buffer zeroing (`clear()`).

### Added

- **Pure-Go DNSTAP export (`specs/004`, `specs/014`, `specs/016`, `D-0064`):**
  - Added `dnstap` as an additional destination exclusively for `log.query`, governed strictly by `D-0038` on-demand
    query-log controls (off by default, 72h cap globally, optional continuous opt-in per zone, non-blocking bounded
    output queue with drop accounting in `udns_log_destination_dropped_total{destination="dnstap"}`).
  - Emits `AUTH_QUERY` and `AUTH_RESPONSE` messages over `unix://...`, `tcp://...`, or `tls://...` (with optional
    custom CA and mTLS client certificates via `log.dnstap.tls_ca_file`, `log.dnstap.tls_cert_file`,
    `log.dnstap.tls_key_file`, plus `log.dnstap.identity`).
  - Frame Streams (`fstrm`) bidirectional framing and Protobuf wire encoding implemented in 100% pure Go with zero new
    external dependencies (`CGO_ENABLED=0`).
- **Prometheus metrics optimization & operational counters (`specs/014`, `specs/016`):**
  - Added `metrics.inhibit_zero` (`UDNS_METRICS_INHIBIT_ZERO`, default `false`) to omit zero-valued series from
    sparsely used transports and counters to reduce Prometheus cardinality.
  - Added `udns_answers_without_aa_total`, `udns_responses_truncated_total`, `udns_socket_rx_errors_total`,
    `udns_socket_tx_errors_total`, and `udns_zone_memory_bytes`.
- **Operational CLI & systemd readiness (`specs/003`, `specs/006`, `specs/016`):**
  - Added `udns-server zone check <file>` for offline validation of BIND and cloud JSON zone files.
  - Added `udns-server zone mem <zone|file>` for offline and database zone + DNSSEC memory estimation.
  - Added `udns-server completion bash|zsh` shell completion script generation.
  - Implemented pure-Go `sd_notify` (`READY=1` / `STOPPING=1` over `NOTIFY_SOCKET` without `libsystemd`) and updated
    `deploy/systemd/udns-server.service` to `Type=notify`.
- **In-memory secret hygiene (`specs/003`, `specs/006`, `specs/007`):**
  - Added explicit `clear()` zeroing of temporary `[]byte` buffers holding DNSSEC private keys, TSIG secrets,
    `master.key`, `backup.key`, and decrypted backup snapshot chunks immediately after use.

## [0.12.0] - 2026-12-25

Phase **F16 (`D-0063`)**: DNS protocol RFCs (EDNS Zone Version, DNS Error Reporting, EDNS Padding, 2024–2025 RRtypes
and SVCB SvcParams, `confine-to-zone`), Linux data-plane and TCP resilience (`SO_REUSEPORT`, `recvmmsg`/`sendmmsg`
batching with O(1) `swap_drop`, socket PMTU/FREEBIND/TFO hardening, coalesced `writev`, adaptive overload timeout,
`slowaccept`), semantic RRL with EWMA and state-transition logging, internal engine optimizations (O(1) wildcard
pointer, dense-ID name compression with atomic rollback, incremental NSEC3 coverage), and XFR refinements (bounded SOA
timers with jitter, IXFR→AXFR negative cache, and XoT pipelining/multiplexing).

### Added

- **XFR refinements (`specs/019`, `D-0063`):**
  - Configurable `[min, max]` SOA timer bounds (`transfer.min_refresh`/`max_refresh`/`min_retry`/`max_retry`/`min_expire`/`max_expire`
    globally and per zone) with `[90%, 100%]` jitter to prevent thundering-herd refresh storms.
  - In-memory IXFR→AXFR negative cache (`transfer.ixfr_fallback_ttl`, default `24h`) per `(zone, primary)` after IXFR
    refusal (`NOTIMP`/`REFUSED`/`FORMERR`) or two consecutive AXFR fallbacks.
  - Full client and server XoT (RFC 9103 §7) pipelining and multiplexing of concurrent SOA/AXFR/IXFR exchanges over
    persistent shared TLS connections with singleflight dial coalescing.
- **DNS protocol & RFCs (`specs/005`, `specs/018`):**
  - **EDNS Zone Version (RFC 9660, option code `19`):** O(1) authoritative `(labelCount, 0, soaSerial)` reporting,
    omitted on non-authoritative referrals, returning `FORMERR` on non-empty query options.
  - **DNS Error Reporting / Report Channel (RFC 9567, option code `18`):** Opt-in global `dns.report_channel` (SIGHUP
    hot-reloadable) plus per-zone override/disable via `PUT /api/v1/zones/{zone}/options`, MCP, and Web UI.
  - **EDNS(0) Padding (RFC 7830 / RFC 8467, option code `12`):** 468-byte block padding applied exclusively on encrypted
    transports (DoT, DoH, DoH/H3, and DoQ), never on plain UDP or TCP.
  - **2024–2025 RRtypes & SVCB SvcParams:** Added wire, text, and validation support for `DSYNC` (`66`, RFC 9859),
    `HHIT` (`67`), `BRID` (`68`, RFC 9886), `NXNAME` (`128`, RFC 9824 in NSEC bitmaps), and IANA SvcParams `dohpath`,
    `ohttp`, `tls-supported-groups`, `docpath`, `pvd`, and `oots` in `SVCB`/`HTTPS`.
  - **Zone isolation (`confine-to-zone`):** Opt-in local zone isolation (`dns.confine_to_zone`, SIGHUP hot-reloadable,
    with per-zone override via `PUT /api/v1/zones/{zone}/options`, MCP, and Web UI).
- **Linux data plane, socket hardening & TCP resilience (`100%` pure Go, `CGO_ENABLED=0`):**
  - `SO_REUSEPORT` (`dns.reuseport`) multi-socket UDP listeners and Linux `recvmmsg`/`sendmmsg` batching
    (`dns.udp_batch_size`, default `64`) with O(1) `swap_drop` compaction.
  - UDP PMTU discovery hardening (`IP_PMTUDISC_OMIT` fallback `IP_PMTUDISC_DONT` on IPv4; `IPV6_MTU_DISCOVER` +
    `IPV6_USE_MIN_MTU` on IPv6), `dns.ip_freebind`, configurable `dns.udp_rcvbuf`/`dns.udp_sndbuf` (2 MiB default),
    `dns.tcp_fastopen`, and coalesced `writev` (`net.Buffers`) on TCP/DoT.
  - Adaptive TCP/DoT idle timeout (`dns.tcp_overload_timeout`, default `500ms`) above 50% of the connection limit and
    `slowaccept` pause on `EMFILE`/`ENFILE`.
- **Semantic RRL & internal engine optimizations (`specs/005`, `specs/006`):**
  - 9-category semantic RRL (`nxdomain`, `error`, `referral`, `any`, `rrsig`, `wildcard`, `nodata`, `dnskey`,
    `positive`) aggregating `nxdomain`/`nodata`/`error` at zone apex (*water torture* mitigation), fixed-point EWMA
    smoothing inside the bounded `< 2 MB` table, and logging exclusively on `block`/`unblock` transitions.
  - O(1) wildcard child pointer per domain node, O(1) dense-ID name compression with LIFO undo rollback on UDP
    truncation (pooled `CompressTable` for large zones), and incremental NSEC3 coverage pre-compilation on point edits.

## [0.11.1] - 2026-12-24

### Fixed

- **API over HTTP/3 (`internal/api`):** Accept bodyless requests (`GET`, `DELETE`, and bodyless `POST` routes) when
  served over HTTP/3 (`quic-go/http3`, RFC 9114), where requests without a `Content-Length` header arrive with
  `ContentLength == -1` and an empty stream; probe 1 byte instead of rejecting `ContentLength != 0`, preserving
  `400 Bad Request` rejection whenever any body bytes are actually sent. This fixes the web administration UI when
  browsers upgrade to HTTP/3 via `Alt-Svc`.

## [0.11.0] - 2026-12-24

Cumulative release delivering phases **F12 (`0.8.0`), F13 (`0.9.0`), F14 (`0.10.0`), and F15 (`0.11.0`)**:
extended DNSSEC algorithms and formal RFC 6781/7583 CSK algorithm rollover (`D-0059`), EDNS Client Subnet RFC 7871
(`D-0060`), native QUIC transports DoH over HTTP/3 and DoQ (`D-0061`), and Primary/Secondary zone transfers (AXFR, IXFR,
XoT, XoQ, DNS NOTIFY, EDNS EXPIRE, ZONEMD), Update Forwarding, and RFC 9432 v2 Catalog Zones (`D-0062`).

### Added

- **F12 (`0.8.0`) — Extended DNSSEC algorithms and formal RFC 6781/7583 CSK rollover (`D-0059`, `specs/006`):**
  - Added support for DNSSEC algorithms `8` (`RSASHA256`, 2048/3072/4096 bits), `10` (`RSASHA512`, 2048/3072/4096 bits),
    `13` (`ECDSAP256SHA256`, default), `14` (`ECDSAP384SHA384`), `15` (`ED25519`), and `16` (`ED448` via
    `github.com/cloudflare/circl/sign/ed448`), generating both SHA-256 (type 2) and SHA-384 (type 4) DS records.
  - Refused obsolete RFC 8624 algorithms (`1`, `5`, `7`) and RSA keys below 2048 bits across signing, API, and validation.
  - Formalized RFC 6781 / RFC 7583 rollover timing with propagation delay `D_prop` (minimum 60 s) and implemented five-step
    conservative Algorithm Rollover (RFC 6781 §4.1.4: `wait_alg_sig` -> `wait_zone_ttl` -> `replace_ds` -> `wait_ds_ttl`
    -> `wait_alg_retire` -> cleanup) preserving `D-0014` CSK semantics.
  - Updated OpenAPI contract (`openapi.yaml` + `internal/api/openapi.json`), MCP `get_dnssec`, Web UI (`DnssecPage`),
    and independent validator coverage for all six algorithms and both DS digest types.
- **F13 (`0.9.0`) — EDNS Client Subnet RFC 7871 (`D-0060`, `specs/017`, `specs/004`, `specs/005`, `specs/014`):**
  - Implemented zero-allocation parsing and serialization of EDNS(0) option code `8` (ECS) in `internal/dns` and inline
    EDNS option serialization in `dns.Builder`, returning `FORMERR` on malformed ECS options.
  - Added per-zone opt-in (`ecs_enabled`, default `false`, via `PUT /api/v1/zones/{zone}/ecs`) and per-view `private`
    flag (`private: true` views strictly evaluate transport source IP and never ECS, returning `SCOPE=0`).
  - Added privacy truncation (max `/24` IPv4, `/56` IPv6) prior to view selection and logging, MMDB prefix-length
    lookup (`CountryPrefix`) for RFC 7871 `SCOPE PREFIX-LENGTH`, `SOURCE=0` -> `SCOPE=0` echoing, conditional `ecs`
    query-log field (and CSV/NDJSON export), MCP `ecs_enabled`, and Web UI controls (`SettingsPage`, `ViewsPage`,
    `QueriesPage`).
- **F14 (`0.10.0`) — Native QUIC transports: DoH over HTTP/3 and DoQ (`D-0061`, `specs/018`, `specs/003`, `specs/016`):**
  - Added `github.com/quic-go/quic-go` exclusively as QUIC/HTTP/3 transport layer (keeping DNS protocol 100% in-house, `D-0024`),
    updating the dependency allowlist (`deps_test.go`) and embedded third-party license notices.
  - Implemented DoH over HTTP/3 (RFC 8484 + RFC 9114) at `/dns-query` on the UDP port of `https.listen` with `Alt-Svc`
    announcement, `doh.http3` (`UDNS_DOH_HTTP3`, default `true`), TLS 1.3, 0-RTT disabled, and live cert hot-reload.
  - Implemented DoQ (RFC 9250) on `doq.listen` (`UDNS_DOQ_LISTEN`, UDP, ALPN `doq`, `:853` / `:2853` in image) with
    2-byte length framing per bidirectional stream, `IdleTimeout = 60s`, `100` concurrent streams/conn, connection and
    rate limits, live cert hot-reload without dropping active sessions, and 0-RTT disabled.
  - Exposed `doq` and `doh-h3` transports in query logs, `/query-log/export`, OpenAPI contract, Web UI, Prometheus
    metrics (`udns_dns_answers_total`, `udns_dns_answer_seconds`), `Dockerfile`, and `deploy/` examples.
- **F15 (`0.11.0`) — Primary/Secondary zone transfers, Update Forwarding, and Catalog Zones (`D-0062`, `specs/019`, `specs/007`, `specs/004`, `specs/013`, `specs/016`):**
  - Enforced strictly monotonic SOA serials (`max(unix_sec, previous_serial + 1)` mod 2³², RFC 1982) for `primary` and
    `catalog` zones, with local IXFR diff history (`local_ixfr_diff`) retained for `max(Refresh+Retry+300s, retention.ixfr_min)`
    and local non-replicated Secondary storage (`local_secondary_state`, `local_secondary_rrset`).
  - Implemented Primary outbound transfers: AXFR (RFC 5936), IXFR (RFC 1995) with diff condensation and automatic AXFR
    fallback, XoT (RFC 9103, TCP/TLS 853 ALPN `dot`), XoQ (RFC 9250, UDP/QUIC 853 ALPN `doq`), RFC 8945 §5.3.1 chained
    TSIG signing, secure-by-default `REFUSED` without `allow_transfer`, and debounced DNS NOTIFY (RFC 1996) with
    exponential backoff retries.
  - Implemented Secondary inbound engine: P2P-replicated configuration with per-node independent transfers and timers
    (`Refresh`, `Retry`, `Expire`), authorized NOTIFY handling, EDNS EXPIRE (RFC 7314) client and server, ZONEMD
    validation (RFC 8976, `disabled`/`warn`/`enforce`), `409 zone_read_only` protection on direct edits, and opt-in
    RFC 2136 Update Forwarding over TCP/DoT/DoQ (with local or passthrough TSIG and immediate IXFR refresh on `NOERROR`).
  - Implemented RFC 9432 v2 Catalog Zones as Producer (`kind: catalog`) and Consumer (`kind: secondary_catalog`) with
    `version="2"`, `<unique-id>.zones` PTR, `group`, `coo`, and strict local Primary protection.
  - Added API routes (`/zones/{zone}/transfer`, `/transfer-status`, `/resync`, `/notify`, `/catalog-members`), CLI
    commands (`zone resync`, `zone notify`), Prometheus metrics (`udns_xfr_out_total`, `udns_xfr_in_total`,
    `udns_notify_sent_total`, `udns_secondary_expire_seconds`, `udns_catalog_members`, `udns_update_forwarded_total`),
    Web UI controls, configuration keys (`transfer.*`, `retention.ixfr_min`), and documentation (`docs/transfers.md`).

## [0.3.12] - 2026-12-22

Public release preparation, official Docker Hub container registry migration (`D-0027`, `D-0050`), automatic Docker
build cache bounding for local verification (`P-06`), and live two-node real-domain validation (`D-0051`).

### Changed

- **Official Docker image registry (`D-0027`, `D-0050`, `specs/003`, `Makefile`, `docs/`, `deploy/examples/`):**
  - Migrated the official multi-architecture container image (`linux/amd64` and `linux/arm64`) from
    `ghcr.io/patrickbrandao/udns-server` to Docker Hub **`tmsoftbrasil/udns-server`** (published with both the version
    tag `:<version>` and `:latest`), updating `Makefile`, `.env`, `docs/docker.md`, `docs/development.md`,
    `deploy/examples/{direct,host-network,traefik}`, and container example checks (`test/containers/`).
- **Automatic Docker build cache pruning during verification (`Dockerfile`, `test/check/dockercache/`, `scripts/`):**
  - Tagged `Dockerfile` cache mounts with explicit project IDs (`id=udns-server-npm`, `id=udns-server-gocache`).
  - Added `test/check/dockercache` and `scripts/check-docker-cache.sh`, invoked by `scripts/check-steps.sh`, to keep
    reclaimable Docker build cache records demonstrably belonging to `udns-server` within `1.5 GiB` (`1536 MiB`),
    handling both `exec.cachemount` and `regular` record types without touching other projects' cache entries.
- **Governance and documentation (`specs/decisions/`, `docs/development.md`, `tasks/PENDENCIAS.md`):**
  - Repository published as public on GitHub (`D-0049`), local-only verification confirmed permanently (`D-0033`),
    artifact signing deferred to pre-`v1.0.0` (`P-02`), and examples updated to `0.3.12`.

## [0.3.11] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 12 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,636 fuzz corpus inputs; `make mvp` encrypted backup
under `10,902 QPS` at `225.2 MiB` cgroup `memory.peak`; `make views` `11,185 QPS`, `99.91% <= 5 ms`, cgroup
`memory.peak` `43.6 MiB`, `28` secrets / `0` leaks).

### Fixed

- **DNS `UPDATE` post-commit `NOERROR` preservation (`internal/server/`):**
  - Marked committed `NOERROR` replies from `respondUpdate` with `Reply.committedUpdate = true`, ensuring
    `limiter.postAllow`, `limiter.checkPreCharged`, and `limiter.check` never drop, truncate (`TC=1`), close TCP/DoT
    connections, or return HTTP `429` after a valid TSIG-signed `UPDATE` has already been committed to SQLite
    (`specs/013`), while still charging the full TSIG cost (`tsigCost`) to the per-network bucket so subsequent excess
    requests are blocked by `preAllow` before committing.
- **DoH concurrency & slow-write protection (`internal/api/`):**
  - Held the `dohGate` concurrency slot (`8` per `/32` IPv4 or `/56` IPv6 network, `64` globally) through HTTP response
    writing and enforced a dedicated `5s` write deadline (`dohWriteTimeout`) via `http.ResponseController.SetWriteDeadline`
    (cleared on `defer` for keep-alive reuse), preventing HTTP/2 `INITIAL_WINDOW_SIZE=0` stream/memory amplification and
    bounding slow readers without saturating the shared HTTP connection pool.
- **Private wire buffer zeroing & safe file opens (`internal/store/`, `internal/sync/`, `internal/geoip/`, `internal/backup/`, `internal/cert/`):**
  - Added `defer clearWireSnapshotPrivate` in `UnmarshalWireSnapshot` (cloning transferred `Private` bytes), moved
    `defer clearWireBatchPrivate` ahead of `json.Unmarshal`, cleared partial `Private` slices on decode errors, and
    zeroed temporary serialized wire slices in `internal/sync/peer.go`.
  - Added `os.SameFile` post-open verification in `cert.readFile` (preserving Let's Encrypt symlinks) and `geoip.Open`,
    and pre-open `os.Lstat` + `O_NOFOLLOW` + `f.Stat().IsRegular()` + `os.SameFile` in `backup.openRegularNoFollow` to
    reject FIFOs and symlinks immediately without blocking.
- **Metrics, retention spec & documentation (`internal/metrics/`, `specs/004`, `docs/`, `deploy/`):**
  - Updated `udns_dns_limited_answers_total` `HELP` and `docs/metrics.md` to include `TCP UPDATE` under `action="dropped"`,
    clarified plain TCP `QUERY` vs `UPDATE`, `dns.rate_limit_exempt` across all four limiters, `updateQueuePerSource`,
    and DoH write deadlines in `docs/dns.md` and `docs/dot-doh.md`, added the TSIG replay tracker row to
    `specs/004-dados-e-retencao.md`, recorded `v0.3.10` metrics in `docs/performance.md`, documented
    `make licenses-write` in `docs/development.md`, and updated examples to `0.3.11`.

## [0.3.10] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 11 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,579 fuzz corpus inputs; `make mvp` encrypted backup
under `10,855 QPS` at `236.9 MiB` cgroup `memory.peak`; `make views` `11,186 QPS`, `99.93% <= 5 ms`, cgroup
`memory.peak` `39.3 MiB`, `28` secrets / `0` leaks).

### Fixed

- **DNS `UPDATE` pre-enqueue rate limiting, per-source queue isolation & DNSSEC `tend()` (`internal/server/`):**
  - Added a per-source `updateQueueGate` (`8` queued `UPDATE`s per `/32` IPv4 unmapped or `/56` IPv6 network out of
    `64` global `l.updates` slots) with idempotent `sync.Once` cleanup and zero map leaks, preventing 1–2 origins from
    starving legitimate ACME DNS-01 updates.
  - Enforced rate-limit `preAllow` before enqueueing `UPDATE` messages on UDP (prior to `bytes.Clone`), DoT, and plain
    TCP (via a dedicated `tcpUpdateLimiter` accounting for `tsigCost` without rate-limiting plain TCP `QUERY` traffic),
    included `tcpUpdateLimiter.dropped` in `Listener.Stats().AnswersDropped`, and replaced single `finishedZone` with a
    `finishedZones` set in `Signer.tend()` to avoid redundant named-view re-signing.
- **Sync deferred local error handling, clock-skew cleanup & private-byte zeroing (`internal/sync/`, `internal/store/`, `internal/log/`):**
  - Added `store.ErrCommitUnknown` to `isTransientDeferredApplyError` and restricted `handleDeferredApplyError` to blame
    and disconnect peers only on peer/protocol errors (`store.ErrDuplicateServerID`, `store.ErrIdentity`,
    `store.ErrSequence`, `*store.InvalidError`), retaining batches and keeping healthy peer connections open on local
    store errors (`store.ErrCorrupt`, etc.).
  - Cleared `WarningClockSkew` on both the original and overwriting peer when `deferAheadBatch` updates `peerID` during
    an unlocked retry, zeroed temporary `Private.Reveal()` copies after JSON serialization in `internal/store/batch.go`
    and `snapshot.go`, and applied `sanitizePlainText` in `LogDebugDNS` when debug logging is active.
- **MCP internal error logging, DoH gate release, cert file check & docs (`internal/mcp/`, `internal/api/`, `internal/cert/`, `cmd/udns-server/`, `docs/`, `deploy/`):**
  - Recorded `toolErrCause` and `toolErrStatus` in both `handleToolsCall` (including JSON encoding failures) and
    `handleToolsList` (`allowedTools` failures), logging internal `5xx` MCP failures at `LevelError` with both `code`
    and `error` cause so server logs match the client-facing problem details.
  - Released the `dohGate` concurrency slot immediately after `RespondDoH` returns (prior to `w.Write(reply)`), validated
    `os.Stat(path).Mode().IsRegular()` in `cert.readFile` while preserving symlink atomic swaps, removed the duplicate
    `Warn` log in `geoipHolder.Reload`, documented the `licenses` step in `docs/development.md`, recorded `v0.3.9`
    metrics in `docs/performance.md`, clarified `docs/dot-doh.md` and `docs/backup.md`, and updated examples to `0.3.10`.

## [0.3.9] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 10 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,478 fuzz corpus inputs; `make mvp` encrypted backup
under `10,867 QPS` at `221.7 MiB` cgroup `memory.peak`; `make views` `11,186 QPS`, `99.93% <= 5 ms`, cgroup
`memory.peak` `43.1 MiB`, `28` secrets / `0` leaks).

### Fixed

- **Multi-master sync deferred retries, peer removal safety & debug token redaction (`internal/sync/`, `internal/log/`):**
  - Updated `retryDeferredBatches` (`internal/sync/engine.go`) to retain deferred batches across transient store/context
    errors (`store.ErrFull`, `store.ErrIO`, `store.ErrWritesStopped`, `context.DeadlineExceeded`, `context.Canceled`)
    instead of silently dropping them, and to increment `invalidBatches`, log warnings/security events, record
    `WarningDuplicateIdentity` when applicable, and close the active peer connection outside `e.mu` on definitive
    protocol/security errors (`store.ErrDuplicateServerID`, `store.ErrIdentity`, `store.ErrSequence`, `*store.InvalidError`).
  - Restricted `isPeerRemoved` (`internal/sync/engine.go`) to treat only `errors.Is(err, store.ErrNotFound)` as a missing
    server record, failing safe (`false`) on transient read errors so healthy peers are never marked removed.
  - Redacted literal `udns_<id>_<secret>` tokens in `sanitizePlainText` (`internal/log/debug.go`) when HTTP debug
    logging is active without affecting normal text or snake_case identifiers.
- **DoT per-source handshake isolation & HTTP listener IPv6 `/56` peer grouping (`internal/server/`, `internal/api/`):**
  - Replaced the global-only `dotHandshakeSem` in `internal/server/` with `dotHandshakeGate`, enforcing both `8`
    concurrent TLS handshakes per source network (`/32` IPv4 unmapped, `/56` IPv6) and `64` globally with idempotent
    cleanup and zero leaks.
  - Grouped `connections.peers` in `internal/api/listen.go` by `netip.Prefix` (`/32` IPv4 unmapped, `/56` IPv6) with
    nil-safe `RemoteAddr()` handling while keeping trusted proxy checks on the exact remote address, and short-circuited
    non-`/api/v1/` paths in `API.find()`.
- **GeoIP path reload resilience, MCP tool error logging & docs (`cmd/udns-server/`, `internal/mcp/`, `docs/`, `deploy/`):**
  - Updated `geoipHolder.Reload` (`cmd/udns-server/geoip.go`) to reuse the existing watcher via `SetFile(newFile)` on
    `SIGHUP` path changes, preserving the last valid MMDB database if the new path is missing or corrupt.
  - Logged the tool error `code` in `internal/mcp` request logs whenever a tool call returns `isError: true`.
  - Clarified `udns_tls_cert_renewal_failing` absence in `docs/metrics.md` and per-item `version` in `docs/mcp.md`,
    recorded `v0.3.8` verification metrics in `docs/performance.md`, and updated documentation and deploy examples to
    `0.3.9`.

## [0.3.8] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 9 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,425 fuzz corpus inputs; `make mvp` encrypted backup
under `10,845 QPS` dropped cgroup `memory.peak` from `256.0 MiB` to `235.7 MiB`; `make views` `11,181 QPS`,
`99.96% <= 5 ms`, cgroup `memory.peak` `43.4 MiB`, `28` secrets / `0` leaks).

### Fixed

- **DNSSEC multi-view wait tracking & DoT pre-parse rate/handshake protection (`internal/server/`):**
  - Updated `Signer.leftAt` (`internal/server/waits.go`) to check `s.group.Served(...)` across the default view **and**
    all named views of the zone on remote peers before finishing `wait_zone_ttl` (`specs/006`).
  - Unified DoT and DoH rate limiting around `preAllow` / `refund` / `postAllow` in `Listener.answerConn` (`tcp.go`,
    `listen.go`, `respond.go`), rejecting rate-limited DoT queries and TSIG-signed `DNS UPDATE` messages before
    `Unpack`, HMAC verification, SQLite commits, or logging.
  - Added a dedicated `64`-slot `dotHandshakeSem` concurrency cap for DoT TLS handshakes in `Listener.admit` without
    evicting established connections or affecting plain TCP.
- **Sync per-source handshake isolation & streaming backup memory reduction (`internal/sync/`, `internal/backup/`, `internal/store/`):**
  - Replaced global-only `handshakeSem` in `sync.listen` with `handshakeGate` enforcing both `8` concurrent handshakes
    per source network (`/32` IPv4 unmapped, `/56` IPv6) and `64` globally, unconditionally paused `p.served` in
    `attachConn`, capped indexed `hello.Addresses` at `20`, preserved active `WarningClockSkew` across
    `retryDeferredBatches`, and removed temporary migration files on `syncFile` failure in `copyDatabase`.
  - Streamed `encodeChunksTo` / `decodeChunksFrom` directly through `gzip.Writer` / `gzip.NewReader` in
    `internal/backup/format.go` (eliminating the full uncompressed `plain` copy in RAM), aligned `defaultMaxFileSize`
    and `defaultMaxDecompressedSize` to `128 MiB`, and added post-open `IsRegular()` validation in `readBackupHeader`.
- **Operations & documentation polish (`cmd/udns-server/`, `internal/api/`, `Dockerfile`, `docs/`, `deploy/`):**
  - Allowed `checkSwitchExpiry` to persist expired `query_log` / `debug` switches in SQLite even when `s.responder == nil`,
    elevated non-`ErrClosed` `RecordAccessBatch` failures in `internal/api/logs.go` to `Warn`, recorded `v0.3.7`
    verification metrics in `docs/performance.md`, clarified `healthcheck` socket fallback and `Dockerfile` ports, and
    updated examples to `0.3.8`.

## [0.3.7] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 8 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,375 fuzz corpus inputs; `make views` 11,184 QPS,
99.96% <= 5 ms, cgroup memory.peak 43.3 MiB, 28 secrets / 0 leaks).

### Fixed

- **DNSSEC peer served-time tracking & data-layer hygiene (`internal/sync/`, `internal/store/`, `internal/log/`, `internal/geoip/`):**
  - Paused and accumulated `Engine.Served` per-peer key durations across peer disconnects (`detachConn` and connection replacement in `attachConn`), ensuring offline/partitioned periods are never counted toward DNSSEC wait durations after reconnection (`specs/006`).
  - Added `defer clear(master)` in `(*Store).useKey`, replaced string-matching in `isPreAuthFrameError` with sentinel `errFrameMissingType`, removed raw `%q` address echoing from `parseRemoteAddress` errors in `internal/log/syslog.go`, and validated `os.Stat(path).Mode().IsRegular()` before `os.Open` in `geoip.Open` to avoid blocking on FIFOs while preserving symlink atomic swaps.
- **API, auth, metrics, OpenAPI & documentation polish (`cmd/udns-server/`, `internal/api/`, `internal/auth/`, `internal/mcp/`, `internal/metrics/`, `openapi.yaml`, `README.md`, `docs/`, `deploy/`):**
  - Logged warnings on errors in `firstCopyDone` and `initLoggingSwitches` (keeping fail-closed startup switches), restricted `Connection: close` in `writeDoHError` to HTTP/1.1 requests (`ProtoMajor == 1`), enforced the Argon2id minimum memory bound (`memory >= 8 * threads`) in `parseVerifier`, added `"geoip_unavailable"` to `knownWarningCodes` in API and MCP, and generalized TLS certificate metric `HELP` descriptions for HTTPS/DoT.
  - Corrected `README.md` DoT summary to `TLS 1.2+`, quoted `"about:blank"` in `openapi.yaml` for YAML 1.1 compatibility, recorded `v0.3.6` performance verification in `docs/performance.md`, and updated documentation and deploy examples to `0.3.7`.

## [0.3.6] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 6 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,314 fuzz corpus inputs; `make views` 11,186 QPS,
99.94% <= 5 ms, cgroup memory.peak 41.4 MiB, 28 secrets / 0 leaks).

### Fixed

- **DoH per-source concurrency & read deadline, HTTP error log throttling, startup switch expiry, and `createZones` write-lock auth (`internal/api/`, `cmd/udns-server/`, `openapi.yaml`, `docs/`, `deploy/`):**
  - Replaced global-only `dohSlots` with `dohGate` enforcing both `8` concurrent DoH requests per client network (`/32` IPv4, `/56` IPv6) and `64` globally, applying a short read deadline (`dohRequestTime`) around DoH body reads (restored for HTTP/1.1 keep-alive), closing connections on `GET /dns-query` with an unexpected body (`400` + `Connection: close`), and returning `Retry-After: 1` on `503` context timeout/cancellation.
  - Added a `64`-burst / `16/s` token-bucket rate limiter to `httpErrorLog.Write` for `LevelWarn` messages while preserving TLS handshake probe logs at `LevelDebug`.
  - Updated `initLoggingSwitches` so expired `query_log` and `debug` switches start disabled immediately while `checkSwitchExpiry` persists `enabled = false` in SQLite.
  - Re-checked `auth.ManageServer` and `auth.CreateZone` inside `Store.Commit`'s `Allowed` callback in `createZones`.
  - Eliminated a background `watch()` test race in `TestTSIGKeyCacheZeroDBReadsAndDynamicUpdates` via deterministic `onWatchRefresh` synchronization (`50/50` `-race` passes).
  - Quoted IPv6 CIDR examples in `openapi.yaml`, recorded `v0.3.5` verification metrics in `docs/performance.md`, updated `docs/logging.md`, `docs/dot-doh.md`, and `docs/development.md`, and updated version examples to `0.3.6`.
- **Sync pre-auth listener throttling, `RemoteAddr` safety, `master.key` buffer hygiene, and DNSSEC signer panic recovery (`internal/sync/`, `internal/store/`, `internal/server/`):**
  - Rate-limited `acceptLoop` handshake-limit warnings in `internal/sync/engine.go` through the shared `preAuthLog` token bucket (`64`-burst / `16/s`), guarded all `RemoteAddr()` calls with nil-safe `remoteAddrString`, and counted invalid pre-auth framing errors (`errFrameEmpty`, `errFrameNotUTF8`, malformed envelopes) in `authFailures`.
  - Cleared temporary master-key / hex buffers with `defer clear(...)` in `internal/store/masterkey.go` without mutating returned key slices.
  - Guarded `s.log != nil` inside `Signer.protect` panic recovery (`internal/server/signer.go`).

## [0.3.5] - 2026-12-19

Post-F7 Audit Cycle (`D-0052`) Round 5 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,247 fuzz corpus inputs; `make views` 11,185 QPS,
99.95% <= 5 ms, cgroup memory.peak 43.8 MiB, 28 secrets / 0 leaks).

### Fixed

- **Pre-authentication sync handshake & security log hardening (`internal/sync/`, `internal/server/`):**
  - Added `readFrameMax` with a strict `4096`-byte pre-authentication frame limit (`maxAuthFrameSize`) in
    `internal/sync/protocol.go` and `internal/sync/peer.go` before `verifyAuth`, preventing unauthenticated
    clients from forcing multi-megabyte heap allocations on `sync.listen`.
  - Added a dedicated `64`-burst / `16/s` token-bucket rate limiter (`preAuthLog`) for pre-authentication
    handshake security logs in `internal/sync/engine.go` and `internal/sync/peer.go`, preserving 100% of
    `authFailures` counts and immediate connection closures.
  - Added isolated `64`-burst / `16/s` token-bucket rate limiters (`unsignedUpdateRefusedLog` and
    `authUpdateRefusedLog`) in `internal/server/respond.go` for `logUpdateRefused`, preventing unauthenticated
    UDP/TCP `DNS UPDATE` floods from saturating `service.log` or suppressing authenticated TSIG refusal logs.
- **S3, sync peer tracking, API, MCP & TSIG resilience (`internal/backup/`, `internal/sync/`, `internal/log/`, `internal/api/`, `internal/mcp/`, `cmd/udns-server/`):**
  - Checked HTTP status before reading `16 MiB` in `ListObjectsV2` (capping non-200 error bodies at `64 KiB` via
    `s3StatusError`) and returned an explicit error when `IsTruncated=true` with an empty `NextContinuationToken`.
  - Kept `recordIncompatibleVersion` from creating unbounded `e.peers` entries for unknown `ServerID`s, tracking
    them in bounded `incompatAddrs` instead.
  - Added `(*Logger).ReadQueriesContext` and wired `r.Context()` through `QueryLogReader.ReadQueriesContext` for
    `GET /api/v1/query-log/entries`.
  - Enforced exact `/mcp` raw path matching in `internal/mcp/mcp.go` (returning `404 not_found` JSON for
    `/mcp/...`, `//mcp`, `/a/../mcp`, `/%6dcp` without leaking SPA HTML).
  - Closed HTTP/1.1 connections (`Connection: close` and `SetReadDeadline`) on DoH `503 Service Unavailable`
    responses in `internal/api/doh.go`, added exponential backoff (`250ms` to `30s`) and duplicate-warning
    suppression to `tsigKeyLookup.watch`, and checked `acme_only` token scope before returning `422` validation
    errors in `createBatch`.
- **Documentation & deploy examples (`docs/`, `deploy/`, `README.md`):**
  - Documented `v0.3.4` verification metrics in `docs/performance.md`, documented DoH concurrency `503` and
    `DNS UPDATE` queue behavior in `docs/dot-doh.md`, clarified `https://` for `https.acme.directory` and
    `log.service: []` security log fallback to `stdout`, and updated deploy/documentation examples to `0.3.5`.

## [0.3.4] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 4 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,176 fuzz corpus inputs).

### Fixed

- **DoH concurrency, rate-limiting & TSIG security log protection (`internal/api/`, `internal/server/`):**
  - Added a `64`-slot DoH concurrency/buffer semaphore (`<= 8 MiB` in-flight wire budget) in `internal/api/doh.go`
    before reading request bodies, returning `503 Service Unavailable` with `Retry-After: 1` when saturated.
  - Pre-checked `dohLimiter` in `Responder.RespondDoH` before `respondContext` (`Unpack`, HMAC-SHA-512, DNSSEC,
    query/debug log), bounded concurrent DoH `OpcodeUpdate` executions (`4` workers / `64` queue returning
    `SERVFAIL` on saturation), and added a `64`-burst / `16/s` token-bucket rate limiter to `logTSIGFailure`.
- **Backup restoration, S3, sync & logging robustness (`internal/backup/`, `internal/sync/`, `internal/log/`):**
  - Grouped `commitExistingZoneDiff` by `(view, ownerName)` (preserving cross-view `CNAME` inheritance exclusivity)
    and split large diffs into `OpDelete`-then-`OpPut` chunks so `backup restore --zone` never fails with
    `store.ErrBatchSize` on `> 1 MiB` multi-view owners.
  - Fixed a real map data race in `peerConn.handleHave` (`internal/sync/peer.go:514`) by cloning `parsed` into
    `c.peerHave` before passing `parsed` to `engine.recordPeerHave`.
  - Re-checked `targetHasStoreData` after acquiring the directory lock in `RestoreNewGroup`, rejected `master.key`
    files `> 1 MiB` in `copyExistingFile`, capped initial `decodeChunks` slice pre-allocation to `min(count, 1024)`,
    enforced `16 MiB` response truncation detection and a `100,000`-object cap in `ListObjectsV2`, cleaned
    `incompatAddrs` via `addrToPeer` on peer removal without recording arbitrary `peerIDStr`, and added
    context-aware `ReadQueryLogContext`.
- **TSIG cache resilience, ACME validation, CLI & docs (`cmd/udns-server/`, `internal/config/`, `internal/auth/`, `internal/api/`, `docs/`, `deploy/`):**
  - Preserved the previous in-memory TSIG snapshot on transient `l.db.Private` errors in `tsigKeyLookup.Refresh`
    with timed retry in `watch`, required `https://` for `https.acme.directory` in `config check`, aligned
    `localReadyz` with `BodyWritesStopped`, rejected malformed token IDs before SHA-256 hashing in `Manager.Token`,
    cloned slices in `SetTrustedProxies`, tracked switch versions in `checkSwitchExpiry`, and aligned documentation
    and deploy examples to `0.3.4`.

## [0.3.3] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 3 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed, 7,110 fuzz corpus inputs).

### Fixed

- **Zero-SQLite DNS hot path for TSIG queries (`cmd/udns-server/`):**
  - Replaced SQLite reads inside `tsigKeyLookup.LookupTSIGKey` with a lock-free in-memory `atomic.Pointer` snapshot
    of active decrypted TSIG keys refreshed on startup, `Store.Subscribe`, `Commit`, `Restore`, and `FirstCopyDone`
    (`specs/001:15` RF-03).
- **API & MCP authorization and throughput (`internal/api/`, `internal/mcp/`, `cmd/udns-server/`):**
  - Enforced `auth.ManageServer` in `GET /api/v1/status` so scoped `viewer`, `editor`, and zone-limited
    `administrator` tokens issued by administrator accounts never receive global `missing_secrets` or server warnings
    (`D-0053`).
  - Converted MCP `access_log` persistence to an asynchronous batched ring buffer (`4096` entries, batches of `64` or
    `25 ms` via `RecordAccessBatch`, `FlushAccess` on shutdown and before `GET /api/v1/access-log`), keeping
    `activeRequests` held through `recordAccess` on all methods.
  - Hardened `checkSwitchExpiry` with transient DB retry and `Enabled: false` notification, normalized `/dns-query`
    in `internal/api/site.go` via `path.Clean`, guarded negative indices in `creationProblem`, and serialized empty
    MCP conflict arrays as `[]`.
- **Multi-master sync, retention, backup & ACME hardening (`internal/sync/`, `internal/store/`, `internal/backup/`, `internal/cert/`):**
  - Preserved paginated `PeerMissingPrivate` (> 256 versions) across full rotation cycles up to `8192` entries per
    peer, reset `snapshotSent` after convergence on long-lived connections, cleared external listeners in `abortStart`,
    and capped `incompatAddrs` at `100`.
  - Protected future out-of-order recreations (`created >= floor`) for default zones, named views, and accounts in
    `purgeItemTombstones` and `purgeReserves`, and applied the HLC timestamp floor to `batch` retention.
  - Hardened S3 XML key validation (`ObjectPrefix` + no `..`), pre-allocation size validation in `decodeChunks`,
    `master.key` rollback on DB rename failure in `RestoreNewGroup`, and ACME `Retry-After` overflow clamping,
    authorization count cap (`100`), and same-origin URL/redirect enforcement.
- **Verification & docs (`docs/performance.md`, `deploy/systemd/udns-server.service`, `test/views/`, `scripts/`):**
  - Expanded `make views` `C-05` secret scan to check all 7 server `master.key` files and `main_boot` across
    `/data/logs` and `docker logs` (28 named secrets, 0 leaks), updated `docs/performance.md` and the `systemd` unit
    port comment (`853`).

## [0.3.2] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 2 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps and 21/21 fuzz targets passed).

### Fixed

- **Multi-master sync & retention (`internal/sync/`, `internal/store/`, `cmd/udns-server/`):**
  - Fixed intra-page and page-boundary sequence gap handling in `peerConn.pushNeeded` (`internal/sync/peer.go`),
    triggering snapshot transfer on retention holes and stopping before out-of-order batches above `localHave`
    without advancing `sentSeq` past the gap.
  - Exposed `(*sync.Engine).PeerMissingPrivate()` and wired it to `store.RetentionOptions.ProtectedBatches` in
    `cmd/udns-server/f4.go` so batches still requested by connected peers in `MissingPrivate` are never purged early.
  - Hardened `versionConfirmedAll` in `internal/store/retention.go` to bound already-purged non-zone-history batches
    against the next remaining batch sequence or `origin.highest` instead of assuming `oldestSeq - 1`.
- **CLI audit logging & MCP parity (`cmd/udns-server/`, `internal/mcp/`):**
  - Recorded `account.reset_password` in `audit_log` for both online (`udns.sock`) and offline
    `udns-server admin reset-password` invocations (`specs/010:78-79`), without logging temporary passwords or hashes.
  - Recorded `backup.create` in `audit_log` for both online and offline manual `udns-server backup create` invocations.
  - Handled `dnssec.ErrZoneName` in MCP `notSignedText` (`internal/mcp/tools_ops.go`) matching the HTTP API message.
  - Persisted expired switch deactivation in `checkSwitchExpiry` and replaced fixed sleep polling in `f4_test.go`.
- **Test stability, E2E secret scanning & documentation (`internal/server/`, `cmd/udns-server/`, `test/views/`, `scripts/`, `docs/`, `deploy/`):**
  - Eliminated UDP/TCP and metrics ephemeral port collision flakes in `internal/server/listen_test.go`
    (`TestListenErrors`) and `cmd/udns-server/parts_test.go` (`TestServeOpenFailures`).
  - Expanded `make views` secret scanning (`C-05`) across both `/data/logs` and `docker logs` of all suite containers
    against all rotated passwords and secrets.
  - Polished `docs/sync.md`, `docs/logs.md`, `docs/configuration.md`, `docs/docker.md`, `docs/mcp.md`, `docs/cli.md`,
    `docs/development.md`, `docs/performance.md`, `README.md`, and `deploy/examples/` for `0.3.2`.

## [0.3.1] - 2026-12-18

Post-F7 Audit Cycle (`D-0052`) Round 1 hardening and conformance release — verified end-to-end with idle-host
`make check-full` (all 39 steps passed) and 1-hour continuous fuzzing (21/21 targets, 169.1M executions, 0 crashes).

### Fixed

- **HTTP API & MCP security/auditability (`internal/api/`, `internal/mcp/`, `internal/config/`):**
  - Restricted `GET /api/v1/status` operational warnings (`backup_failed`, `geoip_unavailable`, `sync_group`,
    `missing_secrets`, `sync_errors`, `no_administrator`) to administrators with sanitized messages (`specs/009`).
  - Fixed inverted `query_log` filter and included `query_log` in MCP `list_zones` and `get_zone` responses; wired
    automatic `access_log` and `audit_log` recording for MCP requests (`specs/012`, `specs/014`).
  - Enabled ACME HTTPS validation when `dot.listen` is configured even if `https.listen` is empty (`specs/018`).
  - Mapped `dnssec.ErrZoneName` to HTTP `422 invalid_record` and guarded `nil` TLS config in `internal/api/listen.go`.
- **DNS security logging & shutdown (`internal/server/`):**
  - Emitted TSIG verification failures, DNS UPDATE policy/auth refusals (`LevelWarn`), and applied DNS UPDATEs
    (`LevelInfo`) to `log.TypeSecurity` without leaking secrets, MACs, or record payloads (`specs/014:26`).
  - Added nil-safe synchronization guard in `Signer.Shutdown` before `Start`.
- **Storage, backup & sync retention (`internal/store/`, `internal/backup/`, `internal/sync/`, `cmd/udns-server/`):**
  - Preserved named zone views and view overrides during `backup restore --zone` (`RestoreZone`).
  - Replaced `PeerConfirmed` TOCTOU synthesis in `cmd/udns-server/f4.go` with direct `(*sync.Engine).PeerConfirmed()`
    including peers in `StatePartial`.
  - Sanitized S3 error bodies respecting UTF-8 rune boundaries and stripping C0/bidi control characters.
  - Extended 24-hour `purgeFiles` orphan temp-file cleanup (`.*.tmp.*`) to `acme/`, `backups/`, and `profiles/`.
  - Raised snapshot chunk ceiling (`maxSnapshotChunks = 1024`) and progressively freed chunk RAM during receive.
- **Container & documentation (`Dockerfile`, `deploy/`, `docs/`):**
  - Declared `2853/tcp` (DoT) in `Dockerfile` `EXPOSE` (`specs/003:29`) and aligned `deploy/examples/` to `0.3.0`
    and hardened `traefik` IPC/msgqueue limits.
  - Updated `docs/` (`api.md`, `logs.md`, `logging.md`, `storage.md`, `web-interface.md`, `performance.md`,
    `development.md`, `cli.md`, `README.md`) to remove stale pre-F6/F7 references, fix broken anchors, document
    LGPD/Marco Civil retention responsibilities, and record `v0.3.0` benchmark metrics.
- **Verification & test stability (`cmd/udns-server/`, `internal/cert/`, `internal/server/`, `test/`, `web/`):**
  - Added end-to-end tests for encrypted backup under reference DNS load (`specs/015:61`), forced API+sync failure
    DNS isolation (`specs/001:90`), cross-suite E2E log secret scanning, and automated file-ownership validation
    (`specs/002:156`).
  - Eliminated timing/port flakes in `internal/cert/cert_test.go`, `test/views/`, `test/roles/`,
    `web/src/pages/zone/views.test.tsx`, and `cmd/udns-server/sync_test.go` (`TestServeReloadSyncSecrets`), and
    updated `test/compare` and `FuzzRespond` (with committed regression seed) to ignore expected `log.TypeSecurity`
    events while preserving strict failure on `log.TypeService`.

## [0.3.0] - 2026-12-18

Phase F7 — DNS over TLS (RFC 7858) and DNS over HTTPS (RFC 8484), developed in parallel with Phase F6 (`0.2.0`) per
`specs/PLAN.md` and verified end-to-end with `make check-full`.

### Added

- Configuration keys `dot.listen` (`UDNS_DOT_LISTEN`, default `""`, restart-required, requires TLS certificate) and
  `doh.enabled` (`UDNS_DOH_ENABLED`, default `false`, restart-required, requires HTTP or HTTPS listener) in
  `internal/config/`, `deploy/examples/config.yaml`, and `docs/configuration.md`.
- DNS-over-TLS listener (`internal/server/`): RFC 7858 TLS 1.2+ with ALPN `"dot"`, asynchronous TLS handshake,
  shared TCP/DoT connection table and limits, dedicated per-source DoT rate limiter isolated from UDP spoofing,
  dynamic `GetCertificate` rotation without dropping active DoT connections (`specs/018`), and support for running
  DoT even with `https.listen` disabled (without exposing TLS-ALPN-01 challenge certs on the DoT port).
- DNS-over-HTTPS endpoint (`internal/api/doh.go`, `internal/server/respond.go`): RFC 8484 `GET /dns-query?dns=<base64url>`
  and `POST /dns-query` (`application/dns-message`) mounted outside `/api/v1` without auth or `access_log`, strict
  RFC 8484/9110 validation (`400`/`403`/`405`/`406`/`413`/`415`/`429`), plain-HTTP refusal outside loopback and
  trusted HTTPS reverse proxies, real client IP propagation behind `http.trusted_proxies` for rate-limiting and
  view selection, `Cache-Control` from minimum response TTL, and `docs/dot-doh.md`.
- Transport observability (`cmd/udns-server/`, `internal/metrics/dns.go`, `docs/metrics.md`, `docs/cli.md`):
  `"dot"` and `"doh"` transports reported in `query.log` and in `/metrics` (`udns_dns_answers_total` and
  `udns_dns_answer_seconds` via `server.MergeStats`).
- Phase F7 end-to-end verification step (`make dot-doh`, `test/dotdoh/`, `scripts/check-dotdoh.sh`, integrated into
  `make check-full`): two independent DNS clients (BIND 9 `dig` and Knot `kdig`) querying UDP, TCP, DoT, DoH `POST`,
  and DoH `GET` (including DNSSEC, `REFUSED`, TLS 1.1 rejection, plain-HTTP `403`, trusted-proxy `X-Forwarded-For`
  view selection), zero-drop live certificate rotation across persistent DoT and HTTPS/DoH connections, rate and
  connection limits, `query.log`, and `/metrics`.

## [0.2.0] - 2026-12-18

Phase F6 — Views by client IP network and GeoIP country (`specs/017`), developed in parallel with Phase F7 (`0.3.0`)
per `specs/PLAN.md` and verified end-to-end with `make check-full`.

### Added

- Pure-Go MaxMind DB v2 reader and live file watcher (`internal/geoip/`, zero external dependencies per `D-0024`):
  supports IPv4/IPv6 and IPv4-in-IPv6 trees (24/28/32-bit records), `country.iso_code` with `registered_country.iso_code`
  fallback, zero allocations in `Country(ip)`, non-blocking startup on missing/corrupt files, atomic live reload
  (polling and `SIGHUP`) preserving the last valid database on corruption, and `FuzzParseMMDB` (1.35M+ executions,
  0 B retained).
- Configuration key `geoip.file` (`UDNS_GEOIP_FILE`, default `""`, reloadable via `SIGHUP`, including path changes
  and unloading) wired through `config.RestartRequired` in `cmd/udns-server/`.
- Schema-free named zone views in `internal/store/` (100% compatible with `0.1.0` databases without migration):
  up to 32 named views per zone (`priority` `1..10000`, ASCII name tie-breaking, CIDR networks and ISO 3166-1 alpha-2
  countries), override-only RRset storage (forbidding `SOA` and managed DNSSEC records) merged over the default view,
  lock-free `ServedSnapshot`/`ViewRule.Match` (0 allocs/op), multi-node sync and snapshot/retention convergence
  without orphan-view resurrection, and shared DNSSEC key/DS signing across default and all named views.
- DNS view selection and multi-view DNSSEC signing (`internal/server/`): single atomic snapshot lookup with lazy
  GeoIP evaluation (0 extra allocs, 371–495 ns/op with 5 views + GeoIP + DNSSEC), `QueryLogEvent.View`, `Signer`
  signing/renewing/rolling keys for default and all named views while gating `DS`/waits on `allViewsSignWith`.
- HTTP API and CLI status for views (`openapi.yaml`, `internal/api/`, `cmd/udns-server/`, `test/roles/matrix.go`,
  `docs/views.md`, `docs/api.md`, `docs/README.md`): `GET/POST /api/v1/zones/{zone}/views`,
  `GET/PUT/DELETE /api/v1/zones/{zone}/views/{view}` (`ETag`/`If-Match`, RBAC, `acme_only` refused), optional
  `?view=` on RRset and batch routes, `status.geoip`, and administrator-only sanitized `geoip_unavailable` warning
  in `GET /api/v1/status` and `udns-server status`.
- Web interface support for named zone views (`web/`, `docs/web-interface.md`): `/zones/:zone/views` CRUD with
  priority/ASCII ordering, read-only viewer mode, GeoIP unavailable warning (`ViewsPage` and `StatusBanner`),
  `?view=` selector in `RecordsPage` with history/link unsaved-change protection and in-flight save-epoch isolation,
  and real Chrome verification (`68` light + `68` dark states).
- Phase F6 end-to-end verification step (`make views`, `test/views/`, `scripts/check-views.sh`, integrated into
  `make check-full`): `0.1.0` database upgrade without data loss, 5 named views per zone (IP + country, NSEC3 and
  NSEC), 168 independent cryptographic DNSSEC proofs (`delv` and `unbound`) across all views against the same DS
  (including `NXDOMAIN`/`NODATA`), live MMDB reload and `geoip_unavailable`, 3-node sync with divergent local MMDBs,
  and `RNF-01` load verification (1 CPU / 256 MB, 40 signed zones × 5 views, 11,185 QPS, `>= 99.9% <= 5 ms`,
  `cgroup memory.peak <= 46 MiB`).

## [0.1.0] - 2026-12-17

First complete MVP release (`D-0007`), verified at full reference scale (5 synchronized servers, 500 DNSSEC-signed zones,
50,000 records, 10,000+ QPS/server within 1 CPU and 256 MB RAM per container), 1-hour continuous fuzzing (20 targets,
163M+ executions), zero-downtime rolling upgrades, and end-to-end defensive HTTP security testing.

### Added

- Phase F5 MVP verification step (`make mvp`, `test/mvp/`, `scripts/check-mvp.sh`, integrated into `make check-full`):
  proves the full `D-0007` MVP target in Docker containers (5 servers × 500 DNSSEC-signed zones × 50,000 records at
  10,998–11,000 QPS/server with 99.99–100% <= 5 ms processing, concurrent API reads/writes, 4-peer propagation <= 1 s,
  and node failure/recovery convergence within 256 MB RAM), 3-node rolling upgrades with zero lost DNS queries
  (`specs/003`), and live HTTP security / page-vs-API/MCP separation tests (12 unusual paths direct and behind a reverse
  proxy, 64-connection per-IP ceiling, >32 KiB body limit, slow-drip header timeout, forged proxy header refusal, and
  web/API burst under continuous DNS load).
- Automated validation of all production Docker Compose examples (`deploy/examples/{direct,traefik,host-network}/`) and
  the `systemd` unit (`deploy/systemd/udns-server.service`) in `make containers` and unit tests (`test/containers/`),
  enforcing resource limits on every service, read-only root, zero literal secrets, `D-0053` non-`UDNS_` Compose
  variables, POSIX message queue isolation, image prefix, and loopback-only metrics in `host-network` mode.
- Production deployment templates and installation guide (`deploy/systemd/`, `deploy/examples/{direct,traefik,host-network}/`,
  `docs/installation.md`): hardened unprivileged `systemd` unit (`udns` user, `CAP_NET_BIND_SERVICE` only, strict
  filesystem isolation, `MemoryMax=256M`, `MemorySwapMax=0`, `TasksMax=256`, `LimitNOFILE=4096:8192`) and three
  production Docker Compose examples (direct HTTPS with published ports, behind a pinned Traefik reverse proxy with
  `UDNS_TRUSTED_PROXIES`, and Linux `network_mode: host` preserving DNS client source IPs), all enforcing full resource
  limits on every service and `${VAR:?message}` for secrets; updated `docs/docker.md`, `docs/README.md` and `README.md`
  for the `0.1.0` MVP.

## [0.0.5] - 2026-12-17

### Added

- Asynchronous batched `access_log` persistence (`Store.RecordAccessBatch` + lazy bounded ring buffer with
  read-your-own-writes `FlushAccess` on `GET /api/v1/access-log` and graceful `SIGTERM` shutdown) and lock-free TTL
  caching of the `debug` switch in `internal/api`, restoring API read latency (`p50=1.94 ms` in `zones500-1g-mixed`).
- Phase F4 containerized end-to-end verification steps in `make check-full` (`test/backup`, `test/mcp`,
  `test/retention`, `test/crash`, `scripts/check-backup.sh`, `scripts/check-mcp.sh`, `scripts/check-retention.sh`,
  `Makefile`, `docs/development.md`): `make backup` verifies encrypted local + S3 backups against pinned multi-arch
  VersityGW, independent AWS SigV4 download and zero-write rejection of 1-bit tampered / wrong-key backups, full
  `--new-group` restoration without the old `master.key` (new `ServerID`, identical DNSSEC DS records for NSEC3/NSEC
  zones, working accounts/tokens/TSIG, and a fresh empty 2nd node syncing), `--zone` restoration after deletion, and
  server self-ACME HTTPS issuance against Pebble via both HTTP-01 and TLS-ALPN-01; `make mcp` exercises an independent
  Streamable HTTP JSON-RPC 2.0 MCP client across transport/auth refusals, all 10 tools with `origin="mcp"` history,
  prompt-injection TXT isolation, and the full role matrix (`viewer`, `editor`, `scoped_admin`, `global_admin`,
  `acme_only`); `make retention` proves every `specs/004` retention period (including S3 30-day rotation on VersityGW),
  restart-safe `query-log`/`debug` auto-expiry, stuck log destinations (FIFO + non-reading TCP syslog) with zero
  security-log loss under DNS flood, and zero secret leaks across all logs in debug mode; and `test/crash` now verifies
  migration `0006` (`audit_log`, `access_log`, `local_switch`).
- Phase F4 server integration and full CLI (`cmd/udns-server/`, `deploy/examples/config.yaml`, `docs/cli.md`,
  `docs/logs.md`, `docs/configuration.md`): mounted `internal/mcp` at `/mcp` alongside `/api` and the web interface
  (with `SIGHUP` trusted-proxy reload); integrated `internal/cert` ACME HTTPS issuance/renewal (HTTP-01 on `http.listen`
  and TLS-ALPN-01 on `https.listen`) and automatic file-backed certificate reload via `cert.File.Watch` with `/status`
  warnings and `metrics.CertCollector`; wired DNS query logging (global timed and synchronized per-zone) and secret-free
  DNS/API debug mode with startup restoration and automatic deadline expiration; started `store.RetentionScheduler` and
  `backup.Scheduler` in `serve` with `metrics.EditsCollector`, `metrics.CertCollector`, and `metrics.BackupCollector`;
  expanded the `<data_dir>/udns.sock` (`0600`) administration socket and implemented the full CLI (`status`,
  `server remove`, `query-log on|off`, `debug on|off`, `backup create|list|verify|restore`, and socket-first
  `healthcheck` with `/readyz` fallback).
- Web interface (phase F4, `web/`, `docs/web-interface.md`): connected all remaining F4 operational screens and controls
  to the real API and removed all `future` feature flags so zero screens remain hidden from administrators; enabled the
  **Logs** section (`Query logging and debug`, `Logged queries`, `Audit`, `Access`) backed by `/query-log`,
  `/query-log/entries`, `/debug`, `/audit`, and `/access-log`; added the **Logged queries** tab with zone filtering,
  cursor pagination, IPv6/duration formatting, and clear operator guidance on `409 log_unavailable` when query logs go
  to stdout or syslog; enabled per-zone **Query logging** in zone **Settings** (`PUT /zones/{zone}/query-log`, 1–72 h or
  indefinite) and the **Change it** link in `ZoneLayout`; updated the status banner to state IP recording and deadlines
  for query logging and debug mode alongside operational warnings (`backup_disabled`, `backup_failed`,
  `certificate_not_renewed`); and extended `web/scripts/browser/real.mjs` and Vitest/axe-core tests to verify all F4
  flows against the real `udns-server` binary.
- Encrypted local and S3-compatible backups, daily scheduler, and restoration (`internal/backup`, `docs/backup.md`):
  exports consistent store snapshots via `store.ExportSnapshot` (excluding sessions, access logs, `master.key`, group
  secret, and local configuration), compresses with gzip and encrypts with AES-256-GCM using the 32-byte `backup.key`
  and authenticated fixed binary header AAD (format version, SQLite schema version, UTC timestamp, nonce, server name);
  provides zero-write `Verify` rejecting tampered files, wrong keys, zip bombs, and future format/schema versions while
  accepting older schemas; writes local backups atomically (`0700`/`0600`, `O_EXCL|O_NOFOLLOW`) with `backup.local.keep`
  rotation; implements a zero-dependency path-style S3 client with AWS Signature Version 4 (`PutObject`, `GetObject`,
  `DeleteObject`, paginated `ListObjectsV2`, `<prefix>/<server_name>/` layout, and `backup.s3.max_age` retention);
  schedules daily UTC backups with random jitter up to 30 minutes and exponential S3 upload retries until the next
  scheduled run with status warnings and `udns_backup_*` metrics; and supports full `--new-group` restoration (fresh
  `master.key`, new `ServerID`, unset `group_id`, identical DNSSEC DS records, `--force` guard) and `--zone` live
  restoration as new `SourceCLI` edits.
- Phase F4 HTTP API routes and full 43/43 role matrix (`internal/api`, `test/roles/matrix.go`, `docs/api.md`):
  implemented `PUT /zones/{zone}/query-log` (plus live `zone.query_log` state and `?query_log` filtering on `GET /zones`
  and `GET /zones/{zone}`), `GET`/`PUT /query-log`, `GET /query-log/entries` (with `409 log_unavailable` when query logs
  do not target files), `GET`/`PUT /debug`, `GET /audit`, and `GET /access-log`; added automatic secret-free `access_log`
  recording for API requests, automatic `audit_log` recording for administrative mutations, sanitized API debug logging
  via `Logger.LogDebugAPI` when debug mode is active, `GET /status` live `query_log`/`debug` switch reporting and
  optional backup/certificate status warnings (`backup_disabled`, `backup_failed`, `certificate_not_renewed`), and moved
  all 8 F4 operations into the active role matrix (`43` active operations × `12` actors = `516` checks, `0` pending).
- Self-ACME HTTPS certificate management (`internal/cert`) implementing RFC 8555 (ES256 JWS, `POST-as-GET`, `badNonce`
  retry, HTTP-01 via `/.well-known/acme-challenge/<token>`) and RFC 8737 (TLS-ALPN-01 `"acme-tls/1"` with critical
  `id-pe-acmeIdentifier` extension) using the Go standard library only, secure `0700`/`0600` atomic symlink-safe
  persistence under `<data_dir>/acme/`, automatic renewal at one-third remaining validity with capped retry backoff that
  preserves the active certificate on failure, automatic periodic reload for file-backed certificates, and observable
  certificate `Status()`.
- Phase F4 Prometheus metric collectors (`internal/metrics`, `docs/metrics.md`) for edits by source
  (`udns_edits_total{source}`), conflicts (`udns_conflicts_total`), inactive RRsets (`udns_inactive_rrsets`), HTTPS TLS
  certificate expiration and renewal health (`udns_tls_cert_not_after_timestamp_seconds`,
  `udns_tls_cert_renewal_failing`), and local/S3 backups (`udns_backup_last_success_timestamp_seconds`,
  `udns_backup_last_size_bytes`, `udns_backup_failures_total`).
- HTTP MCP server (`internal/mcp`, `docs/mcp.md`): Streamable HTTP JSON-RPC 2.0 handler for `/mcp` (protocol
  `2025-03-26`, negotiating `2024-11-05`) with strict Bearer API token authentication (refusing web session cookies,
  Basic credentials, and unencrypted HTTP outside loopback/trusted HTTPS proxies), dynamic per-token tool visibility
  across all 10 tools (`list_zones`, `get_zone`, `list_records`, `apply_changes`, `get_history`, `restore`,
  `create_zone`, `delete_zone` with `destructiveHint: true` and exact `confirm_zone` + `version` checks, `get_dnssec`
  without private keys, and `get_servers` via `SyncProvider`), transaction-level permission re-verification,
  `store.SourceMCP` (`"mcp"`) history origin, prompt-injection isolation for TXT data, and full role-matrix test
  coverage.
- Phase F4 storage retention, operational logs and query-log reading (`internal/store`, `internal/log`, migration `0006`):
  added local-only `audit_log`, `access_log` and `local_switch` (`query_log`, `debug`) persistence with optimistic
  version checks and restart-safe deadline expiration, synchronized per-zone `query_log` state on `KindZone`, backup
  restore identity/group reset helpers (`ImportBackupSnapshot`, `ResetIdentityForNewGroup`), the daily startup-jittered
  local retention purge covering every period of `specs/004` without propagating deletions or following symlinks,
  structured `LogQuery` / `LogDebug` helpers with secret sanitization, and a reverse-paginated `query.log` reader
  covering active and rotated files.

## [0.0.4] - 2026-12-17

Multi-server synchronization, history and ACME DNS-01 (phase F3): independent servers now form a synchronized
multi-master group over TLS 1.3 with shared-secret proof, support RFC 2136 DNS UPDATE with TSIG alongside API tokens
for ACME DNS-01, and expose live cluster status, servers, and TSIG keys in the API and web interface. MCP, full CLI,
self-ACME HTTPS certificates, query logging, and backup/retention come in 0.0.5 (phase F4). The binaries are not signed.

### Added

- Multi-master synchronization engine (`internal/sync`) and storage primitives (`internal/store`, migration `0005`):
  TLS 1.3 (`MinVersion: tls.VersionTLS13`) with mutual HMAC-SHA-256 over TLS 1.3 `ExportKeyingMaterial` and peer role
  (`D-0011`, `D-0012`), 4-byte length-prefixed UTF-8 JSON framing (4 MiB limit), protocol version negotiation (current
  and previous minor), group identity verification and initial-copy adoption, automatic peer discovery and simultaneous
  connection tie-breaking, incremental batch exchange, bounded per-connection missing-private resends, full snapshot
  export/import, `server.Group` DNSSEC coordination, zero-downtime `group_secret` / `group_secret_previous` rotation,
  and slow-peer isolation.
- RFC 2136 / RFC 3007 DNS UPDATE and RFC 8945 TSIG authentication (`internal/dns`, `internal/server`) written in-project
  without external DNS libraries (`D-0024`), supporting TSIG on both `QUERY` and `UPDATE`, asynchronous update execution
  outside the TCP query workers, bounded replay protection, UDP rate-limit weighting for TSIG verification, and
  `acme_only` key scope enforcement.
- Phase F3 HTTP API routes (`openapi.yaml`, `internal/api`, `test/roles`): `GET`/`POST`/`DELETE /zones/{zone}/tsig-keys`,
  `GET`/`DELETE /servers`, live synchronization status via `SyncProvider` on `GET /status` and `GET /servers`, and
  DNSSEC `lost_private` recovery on `confirm-ds` / `confirm-ds-removed` (`35` active operations × `12` actors = `420`
  role-matrix checks).
- `make check-full` adds two phase F3 containerized end-to-end verification steps: `sync` (`test/sync`,
  `scripts/check-sync.sh`) proves 5-server propagation under 100 ms simulated one-way latency (99% <= 1 s), network
  partitions, random `SIGKILL` crashes/restarts and full `snapshot` recovery convergence (RRsets, DNSSEC, history),
  slow/stalled peer isolation, zero-downtime `SIGHUP` group-secret rotation on 3 servers (<= 5 s disconnect),
  bidirectional minor-version compatibility, and D-0012 channel security attacks (TLS < 1.3, pre-auth, wrong secret,
  cross-session HMAC replay, role reflection, active MITM against both wire and real `sync.Engine`, removed server, and
  > 4 MiB / malformed frames); `acme` (`test/acme`, `scripts/check-acme.sh`) runs a real Pebble ACME CA querying `ns2`
  while two independent ACME clients — Certbot via the HTTP API (`acme_only` token) and `lego` via RFC 2136 DNS UPDATE
  (`acme_only` TSIG key) — issue verified wildcard+apex certificates via `ns1`, alongside mandatory negative scope,
  replay, clock-skew, and tampered MAC tests.
- `udns-server serve` wires the multi-master TLS 1.3 synchronization engine (`internal/sync`), live DNS UPDATE + TSIG
  key lookup (`internal/server`, `internal/auth`), DNSSEC group coordination (`SignerOptions.Group`), live `/status` and
  `/servers` synchronization state, Prometheus `udns_sync_*` metrics at `/metrics`, persistent `first_copy_done` waiting
  state across restarts, and zero-downtime `sync.group_secret` / `sync.group_secret_previous` rotation on `SIGHUP`.
- The development cluster (`deploy/dev/docker-compose.yml`) and container checks (`make containers`) now run a real
  3-node synchronized group (`udns1` starts the group; `udns2` and `udns3` join by initial copy and propagate DNS edits).
- Added [Synchronization](docs/sync.md) and [ACME DNS-01 and DNS UPDATE](docs/acme.md) guides (covering API tokens,
  TSIG keys, `nsupdate`, Certbot, `acme.sh`, `lego`, and single-server targeting), and updated `docs/docker.md`,
  `docs/api.md`, `docs/cli.md`, `docs/configuration.md`, and `docs/metrics.md`.
- Web interface (phase F3): **Servers** (administrators) and **TSIG keys** (zone editors and administrators) are enabled
  in the menus and connected to the real API, leaving only F4 screens and controls (query logging, debug mode, audit and
  access logs) hidden until their routes arrive; the status banner links administrators to **Servers** and uses accurate
  zero/singular/plural phrasing for isolated peers and missing secrets; the stale `_acme-challenge` warning adapts its
  wording for viewers and plural counts; DNSSEC `confirm-ds` and `confirm-ds-removed` offer explicit `lost_private`
  recovery after a `secret_missing` refusal; and the real browser test (`web/scripts/browser/real.mjs`) covers both F2
  and F3 screens and error flows.

## [0.0.3] - 2026-12-16

Authoritative server (phase F2): a complete standalone authoritative DNS server with DNSSEC (ECDSA P-256, NSEC3/NSEC,
automatic signing, renewal and key rollover), HTTP/HTTPS API (OpenAPI 3.1), accounts, roles, tokens, embedded web
interface, and automatic third-party license notices. Multi-server synchronization and DNS UPDATE come in 0.0.4. The
binaries are not signed.

### Added

- `make check-full` adds two end-to-end containerized verification steps: `roles` (`test/roles`, `scripts/check-roles.sh`)
  runs the real server behind a real reverse proxy in a 1 CPU / 256 MB container to verify published-port HTTP login
  refusal, `%2F` and `%5C047` URLs behind proxy, every active route in `openapi.yaml` across all roles, tokens, and
  `X-UDNS-Account` (failing on any unmapped route), and 100 simultaneous logins under the automatic memory limit; `load`
  (`test/load`, `scripts/check-load.sh`) measures 10,000+ signed DNS queries/s with concurrent API reads, writes, and
  logins across 500 signed zones (50,000 records) in 1 CPU / 1 GB and 1 CPU / 256 MB containers and a single 49,000-set
  signed zone in 1 CPU / 256 MB, calibrated against an in-run machine reference to catch 2× response-time regressions
  without external-load false positives. Results are recorded in `docs/performance.md`.
- The web interface connects every F2 screen (zones, reverse zones, records, DNSSEC, history and restoration, accounts
  and tokens) to the real API: **Review** simulates record batches (`dry_run`) before saving with problems and warnings
  beside each change; restoration shows dry-run warnings; DNSSEC shows warnings, both `new` and `current` DS records
  during `replace_ds`, waiting-not-started states (`wait_until` / `available_at` null), and `not_enough_memory`; history
  handles server-origin entries with empty authors; sign-in warns and refuses to send credentials over insecure HTTP
  (`window.isSecureContext` false); F3 and F4 screens are hidden from the menus until their API exists; and the real
  browser test (`web/scripts/browser/real.mjs`) runs against the `udns-server` binary directly for every F2 screen and
  role.
- Third-party license notices are collected automatically for everything that enters the Linux amd64 and arm64 binaries
  (Go standard library, Go modules, embedded data files including the password list and NFC table, and npm packages
  bundled into the web interface), embedded in the binary (`udns-server licenses`) and shipped at `/LICENSES` in the
  Docker image; `make check` (`licenses` step) refuses unknown or Apache-2.0-incompatible licenses.
- The web interface is inside the binary and the image: `udns-server serve` delivers it at `/` of `http.listen` and
  `https.listen`, with the API at `/api`. Over HTTP the page opens and the sign-in is refused, except from the machine
  itself. The server sends no `Strict-Transport-Security`. `docs/web-interface.md` says how to open it.
- The web interface talks to the API of the server, in place of simulated data: signing in, the password, accounts,
  permissions, API tokens and the state of the server, with its warnings, work. A change made while another save is in
  progress is no longer lost. `npm run dev` shows every screen with simulated data.
- DNSSEC through the HTTP API: the state of a zone, with the DS for the registrar, what is missing and until when the server
  waits, and the steps to enable it, change the key, disable it and choose between NSEC3 and NSEC. The signatures only go
  away after somebody confirms that the DS was removed, and its wait. A change whose signatures do not fit in the memory of the
  server is refused with a code of its own, `not_enough_memory`, also in the edits of records. See `docs/dnssec.md`.
- Answers with DNSSEC: with the flag `DO`, every answer of a zone with keys has its signatures, and the proof of what does
  not exist, with NSEC3 or NSEC. The signatures are made when the server starts and at each edit, only for what changed. A
  zone that takes long is signed apart, while the edits and the queries go on, and one that has a DS record and is not
  signed yet answers `SERVFAIL`. The log and `/metrics` say when a zone is not signed as it should be, and when a
  signature is out of its time.
- The signatures are renewed by each server, 7 days before their end and a little at a time. The waits of enabling DNSSEC, changing
  the key and disabling it are counted in each server, whatever its clock says, and go on after a restart. A change of key ends by
  itself, and keys that are of no use are deleted after 30 days. The log warns of a clock that cannot be right. See
  `docs/dnssec.md`.
- Zones and records through the HTTP API: list, search, create and delete zones, read and change sets of records, one by one
  or up to 1000 in a batch that is written whole or not at all, read the history and restore from it. Batches and
  restorations have a dry run. An edit of something that changed after it was read is refused, with the current value.
- A zone whose signatures do not fit in the memory of the server is not signed, and what would need them is refused with the
  reason: enabling DNSSEC, a new key, the other kind of proof of what does not exist, or a large edit. Before, the system
  ended the process, again at each start, with all the other zones. `docs/dns.md` says how much each zone needs.
- `udns-server serve` answers the first routes of the HTTP API, on `http.listen` and, with `https.cert_file` and
  `https.key_file`, on `https.listen`: sign-in and session, the password of the account, status, accounts, permissions and
  tokens. Passwords, sessions and tokens are refused over HTTP, except from the machine itself and from the proxies of
  `http.trusted_proxies`. A new certificate, or a new list of proxies, needs no restart. `docs/api.md` has the limits.
- `udns-server admin reset-password <account>` gives an account a temporary password, with the server running or stopped.
- `/metrics` has the answers of the API, the connections of each HTTP service and the end of the certificate.
- The log and `GET /status` say when there is no active administrator.
- The DNS service counts the answers that it sends, by transport, type and response code, and how long they take.
  `/metrics` shows them; `docs/dns.md` says what the times include and what they cost.
- Contract of the HTTP API, `openapi.yaml`: every route, field, limit and error code, with examples and the least role
  of each route. `docs/api.md` explains it, and `make check` verifies it (step `contract`).
- `udns-server serve` opens the database and answers DNS queries from its zones on `dns.listen`, over UDP and TCP. It is
  ready once the zones are in memory and the ports are open, finishes the answers in progress when it
  stops, and does not start, with the reason, when the database or the port cannot be opened. `dns.rate_limit_network`
  sets the limit of all the answers to a network. `/metrics` has the connections and the answers held back, and
  `/readyz`, `/metrics` and the log say when a disk error has stopped the changes. A metrics endpoint that stops by itself
  no longer ends the server.
- `config check`, also with `--json`, and the `started` record say which set of defaults applies: the one of a host or
  the one of the Docker image.
- DNSSEC: keys of ECDSA P-256 with SHA-256, DS records, signatures good for 14 days, and proof of
  what a zone does not have with NSEC3 or NSEC. An edit makes only the signatures of what changed, a zone can be
  signed and renewed in parts, and two keys can sign at the same time while one takes the place of the other.
  `docs/dns.md` has the rules, the time and the memory.
- Accounts, passwords, web sessions, API tokens and permissions, not used by `serve` yet: an administrator for everything,
  and editors and viewers for each zone; passwords kept with Argon2id, checked one at a time so that no number of logins
  takes the memory or the processor away from DNS; limits of failed logins by account and by address; tokens limited by
  role, zones, ACME challenges and expiration. What changes in any server of the group counts at the next use.
  `docs/accounts.md` has the rules.
- Storage, not used by `serve` yet: records restored from the history, by set, by batch or the whole zone at an instant,
  in a new batch and after a preview that says what changes and what does not come back; a preview of any other edit;
  the DNSSEC state of each zone, which steps taken at the same time in two servers never leave without the key that the
  registrar points to; and a step that signs a zone before it takes the place of the one in the answers.
- The web interface saves what was asked for, and only that. Saving an account no longer brings back what another
  administrator had just changed in it, such as a role that was taken away. A change of records that is undone, discarded or
  typed back while it is being saved is no longer lost. Every change refused because somebody else came first shows the
  current value or offers to read it, without loading the page again.
- The web interface no longer locks when the session ends during a save: it asks for the password first, and then the
  changes are there to be saved. A change made right after a save starts from what was saved, and no longer brings the
  value before it back. Who loses the role in a zone stops being offered to change it, and still sees what was typed. When
  another account signs in in another tab, the page asks for its own password again before it sends anything else.

### Changed

- `make validate` now keeps a cache of zone data populated up to right before the old key is retired during a key roll
  and places a fresh validating `unbound` behind it, requires one signature per zone key on every signed set and chain
  record, checks that NSEC and NSEC3 TTLs match `min(SOA TTL, minimum)` (RFC 9077), and prints wrong lifecycle answers
  even when the cycle stops on an error.
- DNSSEC: once a DS record is shown, the server records that in its local database and treats the key as possibly published
  across restarts (answering `SERVFAIL` instead of unsigned when signatures are not ready, keeping the DS visible without
  restarting the wait, and requiring DS removal when disabling). Remembered TTLs now count only running time from when this
  server's answers actually changed, so apart signing, out-of-memory delays, system clock jumps, and late batches from peers
  cannot shorten waits. In signed zones, TTLs above 4 days are served and signed as 4 days with a warning while keeping the
  stored value. Spare keys keep signing for the greater of 24 hours and the last known DS TTL. `Signer.Change` allows
  confirming a new DS with `LostPrivate` when the old key lost its private part. `Status` reads served zone and DNSSEC
  state from a single snapshot, keeps `wait_until` stable between ticks, returns null instants when `wait_ds_ttl` has
  elapsed while waiting for the new key's signatures, and hides `roll-key` with a warning at 10 keys (cleaning unshown
  spares early on a standalone server). Local edits creating or modifying NS records at a wildcard are now refused, while
  already-stored or replicated ones remain active with a warning.
- Restoring a deleted zone with more than 1000 sets (or more than 1 MB) now works in parts via the `rrset` scope on
  the deletion batch, even after older history batches have expired while the sets remain in `dropped_rrset`, and the
  oversized-restoration error for a deletion batch suggests restoring `one set at a time`.
- Version-conflict checks in batch edits no longer read value blobs from SQLite before confirming there are no
  conflicts, and cap full `Conflict.Current.Value` loading to 1 MB per batch (keeping key and current version for any
  further conflicts).
- `make fuzz` now measures retained memory for both repeated and distinct inputs, with a limit of 48 bytes per
  additional execution. `make compare` allows two seconds of scheduling tolerance for the 10-second TCP idle timeout
  and exercises partial queries that arrive one byte at a time.
- `make crash` requires at least one interruption during a write or its commit. It checks CNAME conflicts after zone
  deletion, CNAME records at the zone apex, and replay of a previously restored batch.
- `image-test` retries a failed build with a content-specific context when Docker may have used files from another
  working tree, including failures before the test stage starts.
- A server with `sync.peers` that waits for the first copy of the data of its group says so everywhere, until the copy is
  complete: DNS queries get `SERVFAIL` in place of `REFUSED`, `/readyz` answers 503, `udns_ready` is 0, `healthcheck` fails and
  the API answers `not_ready`. This version does not synchronize yet, so that wait has no end. A server with data never
  waits, also when it reaches no other one, and neither does the server of a new group, whose API no longer answers `not_ready`
  while it has no accounts.
- When the folder or a file of the logs cannot be written, the message of `serve` names the key, `log.file.dir`, besides the
  path.
- An edit, and its dry run, make again only the names that they change and the ones that depend on them, and not the whole zone: in
  a zone of 50,000 sets, some 2 ms of the processor and not 27. The history of batches with records of several types is found in
  a third of the time.
- With one or two processors, the DNS answers no longer wait for the requests of the API, the edits and the renewal of the
  signatures: the server runs at least three things at the same time (`GOMAXPROCS`), and the transactions of the database leave two
  of them free, and part of the time too. `docs/performance.md` has the measures.
- Local verification: `image-test` compares the files that the tests saw with the ones of the working tree, since Docker
  could keep a file of another one, and can run more than once at the same time in one working tree.

### Fixed

- `GET /zones/{zone}/history` now caps each page at about 128 KB or 500 changes (and reads at most 64 KB chunks per
  database transaction, always returning at least one complete batch and returning `next_cursor` for the rest), preventing
  history reads over 1,000-set batches in large zones from monopolizing the database and pushing API read/write tail
  latencies past their targets.
- Docker: building the image from a Linux checkout created under `umask 077` (mode `0600` files and `0700` folders) no
  longer fails with `permission denied` in the unprivileged `test` stage; `deploy/dev/README.md` documents the per-file
  `chmod 0644 deploy/dev/config.yaml` needed for the read-only bind mount under `umask 077` without changing account or
  directory permissions.

### Security

- `scripts/check-folder.sh` now refuses a group-writable folder with a private group when `ls` does not report access
  control lists with `+` (such as BusyBox), refuses when `getent` fails instead of ignoring its exit code in a pipeline,
  and preserves trailing newlines in the folder name. `scripts/release.sh` ignores `..` and symbolic links in
  `interface.at` and skips an unreadable `interface.at` instead of blocking later runs.
- The web interface sends the expected account name in `X-UDNS-Account` on every session request, and the server refuses
  with 401 `wrong_account` without changing anything if the session belongs to another account (optional for other clients,
  ignored with tokens, never a credential). Changes in one browser tab can no longer be saved under another account that
  signed in while the tab was loading or whose sign-in response was lost after setting the cookie.
- The permission is checked again when a change is written. Before, a change that was waiting when the account was
  deactivated, or lost its role, its session or its token, still went in.
- A token, of any role, no longer creates, changes or deletes accounts and permissions, nor resets passwords: that takes a
  session. The contract says the same of TSIG keys. A token that leaked could leave an administrator behind.
- An administrator changes the own password only with the current one, and not in the page of the account. A session left
  open is still enough to create another administrator, which can reset any password: `docs/accounts.md` says so.
- One account takes at most 8 of the 32 places of the queue of logins. Before, anybody with an account could fill it from 7
  networks, and keep everybody else out.
- A request made at the same time as a change of the own password no longer ends the session that made the change.
- User names and passwords are the same whether the keyboard writes an accent as a part of the letter or apart from it.
  `admin.password` is counted in the same way, and a name with the capital `İ` is the same one however it is typed.
- A token needs a name that can be seen: the blank pattern of Braille is not one.
- Each start of the server warns in the log when `admin.username` and `admin.password` are still set and there already is an
  administrator.
- A token only for ACME challenges is no longer told the name and the type of another set of the zone, when a change of a
  challenge is refused because of it.
- `docs/api.md` warns of a proxy in the machine of the server that sends no forwarding header: its clients look like the
  machine itself, and their passwords are accepted over HTTP.

## [0.0.2] - 2026-12-14

### Added

- Storage engine, not used by `serve` yet: an SQLite database in the data folder, with each confirmed transaction on
  disk, numbered migrations with a copy made before them, secrets encrypted with a local master key, and a single
  process per data folder. After an input/output error while a change is being confirmed, its result is reported as
  unknown and writes are refused until the server restarts; reads go on.
- Storage of zones, sets of records, accounts, permissions, tokens, keys and servers, not used by `serve` yet: changes in
  batches written whole or not at all, a version for each item that a wrong clock does not break, refusal of an edit
  over an old version with the current values, history with the previous values and without any secret, zones as they
  were at any instant of it, and the same result in every server whatever the order in which batches arrive. What is done
  on a zone or an account that another server has deleted has no effect on a new one of the same name. A key or the hash
  of a password that is still on the way from another server is known to be missing, and no edit loses it. A batch more
  than 24 hours ahead of the clock waits. `docs/storage.md` has the rules.
- Zones in memory made from the database, not used by `serve` yet: each change is in the answers whole or not at all,
  right after it is on disk. An edit is refused only for the problems that it makes in the zone; the ones left by
  simultaneous edits of other servers are returned as warnings.
- Storage, not used by `serve` yet: a database whose header has an unknown version of the file format is refused at the
  start, and not at the first change; a change whose time is over stops waiting for another program that holds the
  database; and the refusal of a deletion that would bring back inactive records says so, and how to delete them too.
- Storage, not used by `serve` yet: a private part that no server has any more holds back no other change, and the store
  says how many items wait for one; the result of a batch says which zones and accounts it took away without its server
  knowing of them, and the history marks the sets lost in that way; the changes kept in reserve for each item have a
  limit. After a crash, a damaged `udns.db` whose damaged part is whole in `udns.db-wal` is recovered, and a refusal
  leaves both files as they were.
- Storage, not used by `serve` yet: the server refuses to start when it cannot write its database, instead of failing at
  the first change, and says when the disk is full at the start after a crash. The history no longer marks as lost the
  TSIG keys and permissions that the deletion of their zone knew of.
- Reading and writing of DNS messages, with name compression, EDNS(0), records of unknown types and truncation to a
  size limit. The server does not answer queries yet.
- Records in text and in binary, with checks that say which field is wrong and why: SOA, NS, A, AAAA, CNAME, MX, TXT,
  PTR, SRV, CAA, DS, TLSA, SSHFP, SVCB, HTTPS and the DNSSEC types that the server makes. `docs/dns.md` has the format
  of each one.
- `ech` (Encrypted ClientHello, RFC 9848) in SVCB and HTTPS records, in Base64. Parameters in an alias, with priority 0,
  are refused.
- Verification and signing of messages with TSIG (RFC 8945), with `hmac-sha256` and `hmac-sha512` and a tolerance of 300
  seconds between clocks. The answer to a truncated signature is truncated to the same length, as the clients of BIND
  9.20 require. No operation uses it yet.
- Web interface: prototype of every screen (sign-in, zones, records, reverse zones, DNSSEC, history, accounts, tokens,
  TSIG keys, servers and logs) with simulated data and a permanent notice that says so; it changes nothing in the server.
- Web interface: a page that the role does not open shows "Page not found"; every form asks before losing what was typed;
  the notices stay on the screen when the page scrolls, also on phones; a session that ended is no longer shown as a
  server that does not answer; a temporary password can be seen while it is typed.
- Web interface: the contact of a zone is typed and shown as an address, also when the SOA record is edited. A dot before
  the `@` is escaped in the record, as RFC 1035 asks: `first.last@example.net` is `first\.last.example.net.`. An address
  that does not fit in a DNS name is refused, with the reason, and so is a name server with an `@`. The name that goes
  into the record appears while the contact is typed, also when a zone is created, and a contact that nobody touches
  stays as it was when another field of the record changes.
- Web interface: characters that cannot be seen, or that turn a text around, appear with their codes in every name,
  record and message, so that a name cannot pass for another; copying still gives the exact text. Going back in the
  browser asks before losing what was typed. All the notices at the top fit on a small phone. An answer that is not from
  the API, such as a page of a proxy, is explained. The focus returns to the button after a token or a key is shown.
- Web interface: an incomplete or malformed answer of the API is explained in the page, without losing the menu or what
  was typed, and so is a page that cannot be shown. An error always has a text, a very long one is cut, and a refusal
  for too many attempts says when to try again. On very short screens, as with the page enlarged to 400%, the notices
  and the pending changes scroll with the page. A sign-in never leads to the pages that end the session or ask for it
  again, and more characters that cannot be seen appear with their codes.
- Web interface: the notices and the pending changes stay on the screen only when they leave enough of it to the page,
  whatever its width and height, and never cover what the keyboard reaches. When they scroll with the page, the bar of
  pending changes and the review say that the server is isolated or late. A message in the corner no longer covers "Save
  changes". A change that the server accepted with an answer that cannot be read is no longer shown as not made, and a
  token or a key whose secret was lost in that way says so.
- Web interface: a change without an answer (the connection fell, a proxy answered 502 or 504, or the answer cannot be
  read) is said to be possibly made, and never made or not made. What was typed stays, and another attempt does not save
  over what is there: changes already saved leave the pending ones, and each reverse zone has its own result. The review
  of the changes always says that the server is isolated or late, also when it covers the notices, and a new notice is
  brought to the screen when another one is open.
- Web interface: the review of the changes keeps the state of the server on the screen while it scrolls, and a screen
  reader says when it changes. Only an error with a code of the contract says that nothing was saved, and a redirection
  of a proxy is never followed. The form of a token or of a key whose answer was lost says whether it is on the list. A
  filter no longer loses letters typed while a long list is drawn, and a change that was never sent is no longer said
  to be already saved.
- Protection against DNS messages made to take long to read: a limit of work proportional to the length of the message,
  which no message that follows the RFCs reaches, however its names are compressed, and a check of the header that
  refuses early the queries that no client sends. `docs/dns.md` has the rules.
- Answers from zones in memory, not used by `serve` yet: wildcards, delegations with their addresses, aliases, negative
  answers and truncation, without DNSSEC; and the checks of a zone as a whole, which tell what refuses an edit from what
  is only a warning. `docs/dns.md` has both lists.
- Listening for DNS queries over UDP and TCP, on IPv4 and IPv6, not used by `serve` yet: answers leave from the address
  that was asked, connections take several queries at a time, and there are limits for equal answers to the same
  network, for connections (1000, and 50 for each source), for their time without use (10 seconds) and for their memory.
  `docs/dns.md` has all of them.
- Limit of 200 answers over UDP in a second to the same network, whatever the names, besides the one of equal answers. A
  TCP connection counts in its limits until the client has received its answers, and without file descriptors left the
  one that has been longest without use gives its place. `0.0.0.0` and `[::]` listen over their own IP version only, and
  queries to the broadcast address of a subnet are ignored.

### Changed

- Local verification: what `make check` and the `pre-push` hook build is kept in `.cache/check-cache/` of the main
  working tree and in the Docker volume `udns-server-check-cache-<uid>`, each with a limit of 4 GiB, instead of growing
  in `HOME` and `TMPDIR` with every commit. The volume `udns-server-check-gocache-<uid>` of earlier versions is no
  longer used and can be removed. The output of the hook also hides bytes outside valid UTF-8 and every invisible
  character.
- `make dist` compiles everything in folders of its own, empty at the start and removed at the end, and takes the Go
  modules only from files that match `go.sum`: nothing old or changed in a cache reaches the binaries of a version.
- Answers from zones in memory: a delegation whose addresses do not fit even over TCP is answered with its servers and
  the addresses that fit, with `TC`, and no longer without records; the `SERVFAIL` after a defect has the question and the
  OPT record; and names with thousands of types, chains of aliases and long names take much less time.
- `make check-full` gives the signed zones of the server to `dnssec-verify`, `kzonecheck`, `ldns-verify-zone`, `delv` and
  `unbound`, with and without defects, and follows with five resolvers a zone that gets DNSSEC, changes its key and ends
  it, while the server is killed at each step (step `validate`).
- `make check-full` compares the answers of the server with the ones of BIND, Knot and NSD, and runs every fuzz target for
  15 minutes in all. `docs/development.md` has each difference that is accepted, with its reason.
- `make check-full` kills a process that writes to the database with `SIGKILL`, at least 600 times at random moments, and
  checks after each one that every batch is whole or absent, and that no confirmed one was lost.
- The same test also sends batches again, out of order and without their private parts, and edits that have to be refused,
  and compares what the database keeps for later batches: changes in reserve, deletions and the sets of deleted zones.
- A large delegation over TCP has every set of addresses that fits, also after one that does not. On Linux, a connection
  whose client never closes its side is forgotten 10 seconds after the server closed it, instead of 60.
- `make check-full` notices a server that has to be asked again, closes a connection too soon or too late, or sends an
  answer of a byte more or less than each limit, over IPv4 and IPv6; and a fuzz target whose processes take more than
  1 GiB of memory.
- It also notices a server that answers twice or takes long to answer, `DO` missing over TCP, and a fuzz target that keeps
  a little memory at each execution; and it compares, after each interrupted write, the source, the time and the previous
  values in the history, permissions, TSIG keys, servers of the group, sets without effect and a full reserve. Long
  fuzzing refuses to run with a Go cache that is not the one of the verification, instead of removing files there.
- `make image` compiles the binaries as `make dist` does, outside the build cache of Docker, and prints the SHA-256 of
  each one, read back from the image. No variable of the environment changes the binaries of `make dist` and `make image`
  any more: only the ones that `make check` keeps reach them. The folder that a killed run left in `.cache/` is removed
  by the next one.
- The Docker image has the same binary as the release, with the sums of `SHA256SUMS`, for amd64 and arm64
  (`docs/docker.md` says how to check it). Its defaults come from the file `/.udns-server-image`, which only the image
  has, and no longer from `-X main.profile=container`, which does nothing now: an image of your own that copies only the
  binary has the defaults of a host. With another content in that file, every command fails with a message that names it.
- `make dist` and `make image` never run a Go toolchain already extracted in the module cache, which nothing checks, and
  take nothing from an npm workspace in a folder above the repository. `make image` runs the tests of the image every
  time, gives the image its name only after it reads the binaries back, and leaves no image when it fails. Both work in
  a folder with spaces in its name.
- Local verification: the tests inside the image build have the limit of 30 minutes of `make check`; a package whose
  tests take more than 5 minutes is named in a warning; and a test that skips fails `store-norace` too.
- `make image` of a version stops when `dist/` has no `SHA256SUMS`, or when it lacks the sum of a binary, and reads both
  forms of that file. `make crash` leaves nothing in the build cache of Docker.
- `make dist` and `make image` calculate the name of every Git object of the commit and of its history again, and stop when
  one has another content or is missing, as in a shallow clone. They run no program named in the configuration of Git,
  nor any `node` or module from a `node_modules` in a folder above the repository.
- `make check` passes when `TMPDIR` has two slashes together, or when a script adds one to a `TMPDIR` that ends in one, as
  on macOS.
- `make dist` and `make image` build the web interface only in a folder where no other user can put a `node_modules`, also
  during the build, nor in one above it: with a shared `TMPDIR` such as `/tmp`, and nowhere else to build, they stop and ask
  for another one. They also refuse a `core.worktree` that names another repository and an output folder that Git does not
  ignore, however it is written, tell a partial clone and a history that `git fsck` refuses from a missing object, and
  leave nothing after `Ctrl+\`.

## [0.0.1] - 2026-12-13

Foundation (phase F0): the server starts, reads its configuration, writes logs and stops. It does not answer DNS
queries yet. The binaries are not signed.

### Added

- Initial specifications, decisions and plan.
- `udns-server version` command, showing version, commit and platform as text or JSON (`--json`).
- Web interface skeleton, embedded in the binary: navigation, light and dark themes, overview and "page not found".
- Configuration from a YAML file and `UDNS_*` variables, with secrets from files and validation that says where
  and why; commented example in `deploy/examples/config.yaml`.
- Local verification with `make check` (format, lint, tests with coverage minimums, vulnerability and secret scans,
  Linux builds) and a `pre-push` hook that runs it.
- JSON logs through in-memory queues that never block, to files with rotation by size and age, local syslog,
  remote syslog (RFC 5424 over UDP, TCP or TLS) and standard output.
- `udns-server serve`, which starts the server in the foreground, stops within 10 seconds on `SIGTERM` or `SIGINT`
  and reloads the log level on `SIGHUP`; `config check`, `group secret` and `healthcheck` commands; `/healthz`,
  `/readyz` and Prometheus `/metrics` with process and log queue metrics.
- Docker image for Linux amd64 and arm64 (`scratch` base, user 10001, health check by `udns-server healthcheck`),
  built after `go vet` and the Go tests pass, and a development group of three servers with `docker compose up`.
- `make check-full` builds the image and starts the development group under a Compose project of its own, and proves
  by running them the container limits of specs/003 and the F0 exit criterion; `make dev-up` and `make dev-down`
  start and stop the development group; `make dist` and `make image` build the artifacts of a version.

### Changed

- Local verification: Go tests and coverage also on Linux in Docker (now required), lint and compilation of every
  package for Linux amd64 and arm64, `go mod tidy` and first-load budget checks, a narrower secrets allowlist, a
  `pre-push` hook that checks exactly the pushed commits, and `make check-full` with imported vulnerable packages and
  the browser test.
- Local verification: `make check` refuses `-i`, `-n`, `-t`, `-q` and `-e` and prints its success line only when every
  step passed, the hook ignores `MAKEFLAGS` of the shell, an inline allow comment of gitleaks no longer silences a
  finding, and two new steps fail a Go file that no checked platform builds and a test that fails in the test stage
  of the image; `test/check/selftest.sh` runs chosen cases (`--list`).
- Local verification: `make check` fails a file that Git ignores in the source folders and a Go test that skips
  without an entry in `scripts/test-skips.txt`, and the Linux tests get a full tmpfs for the disk-full test;
  `make check-full` checks the container limits and the health check against the values of specs/003, the test stage
  under the binary and the exact files of the build context; `make dist` and `make image` build only a commit of
  `origin/main` (`RELEASE_REHEARSAL=1` for a rehearsal) and warn without its tag.
- Docker: loading the build context takes about a second instead of 10 to 20 seconds with `web/node_modules`:
  `.dockerignore` leaves out the folders of dependencies, caches and Git before its other patterns. The context has
  the same files as before.
- Local verification: `make check` also refuses `-o`, `--eval`, any variable on the command line or in `MAKEFLAGS`
  (outside `make dist`, `make image` and the development group), a forged `MAKECMDGOALS` and `TOOLS_DIR`; its steps
  and the `pre-push` hook run with only a listed set of environment variables (no `GOFLAGS`, `NODE_OPTIONS`,
  `npm_config_*` or `GIT_*`), and the hook takes the tools from `.tools/` of the working tree; `-O` of GNU make 4 is
  accepted.
- Local verification: `make check` fails a package whose tests never run (a `TestMain` without `m.Run`) and any tool
  folder or output file left in the source folders (only `.DS_Store` passes); the test stage of the image, the
  timing of the health check and the speed block of `.dockerignore` are checked against values written in the
  tests; a release rehearsal (`RELEASE_REHEARSAL=1`) is marked `<version>-rehearsal` and written to
  `dist/rehearsal/`.
- Local verification: `make check` checks the whole `Dockerfile` against its instructions written in the tests, and
  refuses what Docker and the tests could read differently (parser directives, `SHELL`, `ONBUILD`, heredocs, a
  continuation followed by a blank line or a comment or in the middle of a word, quotes and backslashes in the paths
  of `COPY` and `ADD`, tabs and control characters); `make check-full` requires every Go test file in the build
  context and an `ok` from every package with tests in the test stage of the image, and takes the lines of the speed
  block of `.dockerignore` in any order.
- Local verification: `make check` and `make check-full` run their steps while `make` reads the `Makefile`, so no
  option that skips recipes can end them with success; variables of the guard of the `Makefile` are refused too, and
  `-o` is found in the whole command line; the `pre-push` hook starts again with a clean environment, ignores
  `GIT_WORK_TREE`, `GIT_CONFIG_*`, `SHELLOPTS` and exported shell functions, compares the clean copy with the commit,
  and runs the `Makefile` and scripts of the commit, never those of the working tree.
- Local verification: `make check` checks every pattern of `.dockerignore` against the ones written in the tests, so
  that no pattern leaves Go test files out of the test stage of the image unseen, and refuses any other
  `*.dockerignore` in the root of the repository, which Docker would read instead; a comment such as
  `# VERSION=dev is the default` is refused only at the top of the `Dockerfile`, where Docker reads directives.
- Local verification: an exception added to `.dockerignore` and to `wantDockerignore`, anywhere in the file, passes
  `make check` with no other change; a parser directive of the `Dockerfile` with a space outside ASCII after the `#`,
  which Docker reads, is refused.
- Local verification: `make check` fails, naming what is missing, when `.dockerignore` and the tests no longer keep a
  family of secrets, keys, certificates, databases, backups or logs, `.git` or `tmp/` out of the build context.
- Local verification: `make hooks` stores the absolute path of `.githooks/` of the main working tree, for all its
  worktrees, so a push with `GIT_DIR` or `--git-dir` from another folder no longer skips the `pre-push` hook (run
  `make hooks` again in existing clones); the hook checks every commit that the remote does not have, oldest first,
  not only the last one; a `go.work` that Git ignores no longer reaches the check; a failing case of
  `test/check/selftest.sh` keeps its whole output in a file.
- Local verification: `make check` runs from start to end on a Linux machine too, and a Go file that only macOS builds
  (`*_darwin.go`, `//go:build !linux`) is refused on macOS too.
- Local verification: the `pre-push` hook blocks a push whose source (`HEAD`, a branch, an expression) changed during
  the check, since over HTTP Git would send the new commit unchecked (push by hash: `git push origin <hash>:main`);
  it reads a source with spaces correctly, asks the remote for its `main` instead of trusting `<remote>/main`, shows
  no control character of a commit or ref, and no longer suggests to rewrite a published commit; `make hooks` works in
  a folder with spaces in its name.

### Fixed

- Configuration: errors never repeat URL credentials, named pipes and devices are refused without blocking, empty
  variables count as not set, files readable by the group warn, and error output is limited in size.
- Configuration: an empty `UDNS_*_LISTEN` variable turns that service off, as an empty address in the file does;
  other empty variables still count as not set.
- Configuration: a value that spans more than one line of the file is refused in every key, so that a quote left
  open can no longer swallow the administrator password into a valid path; values of keys that are not secret
  cannot hold control characters, and invalid names of unknown `UDNS_*` variables are no longer shown. YAML syntax
  errors name a tab in the indentation and point to the quote left open, and problems follow the order of the file.
- Configuration: turning off the DNS, HTTP, HTTPS and synchronization addresses together is an error; an empty
  `dns.listen`, an empty `sync.listen` with `sync.peers`, and an empty `https.listen` with certificate files warn.
- Web interface: the page is sent with `Cache-Control: no-store`, since it carries a new nonce in each response, and
  the nonce goes in at an exact marker in the page.
- Configuration: YAML errors never repeat text of the file, such as an unquoted secret read as a tag or an alias;
  `https.acme.directory` and `backup.s3.endpoint` refuse a query or fragment; URL errors show at most the scheme and
  host; an explicit `!!null` tag with a value is refused.
- Logs: records lost by a failed write count as failed, without cut lines on a full disk; file limits hold when
  rotation fails; long records are cut with a `truncated` mark, also to fit UDP syslog; queues are limited in memory;
  shutdown accounts for every record; security records are never turned off; more secret names are redacted and
  field names are unique.
- `serve`: the shutdown ends on time even with the standard output and the standard error stuck in the same pipe;
  `SIGPIPE` is ignored, so a log reader that goes away no longer ends the server; `SIGHUP` reports a changed secret,
  by name, among the keys that need a restart; metric label values with invalid UTF-8 no longer break `/metrics`.
- Docker: the service user can read `/etc` again, so the CA certificates, `/etc/resolv.conf` and `/etc/hosts` work
  and names of other servers resolve; the containers have no writable `/dev/shm` (`--ipc none`); files that Git
  ignores stay out of the build context; the Compose-only variables of `.env` are now `DEV_*`, so
  `udns-server config check` accepts the `.env` file.
- Configuration: errors and warnings never repeat a value from the file or a variable, of any key, nor the name of
  an unknown key, nor the path of a `_file` form; they name the key or section, the line and column or the variable,
  the list item and the reason, so a secret swallowed by a quote left open is never shown.
- Logs: the server does not start when a log file or the log folder cannot be written, and says which and why; a
  shutdown that runs out of time counts every record left behind as dropped; each log queue holds its full capacity
  of records of up to 1 KiB (general 64 MiB, security 4 MiB, per destination 8 and 4 MiB).
- `serve`: a failed start waits up to 5 seconds for a slow standard error, so its message is no longer lost, and an
  incorrect option no longer leaves the process stuck on a standard error that nobody reads; `SIGHUP` no longer
  lists every key, secrets included, as needing a restart when only their lines moved in the file; `healthcheck`
  errors name `metrics.listen` without its value.
- Docker: `/dev/mqueue` is no longer writable in the containers (read-only tmpfs and `--ulimit msgqueue=0`); keys,
  certificates, credentials files (`.netrc`, `credentials.json`, `htpasswd`, SSH keys, `*.token` and others) and
  `.grill/` stay out of Git and of the build context, in any folder.
- Logs: a record counts the memory it really holds, so a burst of large records no longer makes the queues drop
  security records early; a record keeps at most 64 fields; field names are redacted word by word (`auth`, `jwt`,
  `token_value` are hidden, `dnskey`, `key_id`, `has_password` are not); query and debug records never delete service
  log files; a log file older than `log.file.max_age` that cannot be rotated is emptied; a line cut on the standard
  output is ended at shutdown.
- `serve`: the report of lost log records at the end lists, without adding them up, the records that never got into
  each queue and, per destination, those dropped and those failed, and it appears whenever a record was lost;
  `SIGHUP` no longer ends the process during a failed start; a failed start with both outputs stuck ends in about
  5.7 seconds instead of 11. A configuration path with a control character, in `--config` or `UDNS_CONFIG`, is
  refused without being shown. With an invalid build profile, every command ends with code 1 even when nobody reads
  the standard error. The restart warning of `SIGHUP` lists the keys that changed in the log field `settings`
  (was `keys`).
- Configuration: a value written on the line below its key, even after a comment, and a list item below its `-` are
  refused, so that the line below can no longer become the value; a long list on one line is checked in linear time
  again (a 1 MiB file loads in well under a second); a UTF-32 file is named as such.
- Docker: the containers can no longer create System V shared memory, message queues or semaphores (IPC limits of 0
  in `sysctls` and `--sysctl`); names of keys, certificates, credentials, `.env` files, databases and backups are
  kept out of Git and of the build context in any case (`ID_RSA`, `X.KEY`), with more names (`*.ppk`, `*.pk8`,
  `*.pkcs12`, `*.jceks`, `*.ovpn`, `kubeconfig`, `.dockercfg`, `secrets.yaml`, `credentials.yaml`, copies such as
  `id_rsa.old` and `x.key.bak`); Git also ignores `.env` in subfolders and `*.sqlite` files, as the build already did.
- Logs: a log file is never opened through a symbolic link: a link in place of a log file stops the start, without
  changing the link or its target, while the log folder may still be a link; a rotated link is deleted, never its
  target; the empty `.write-check-*` files left by a server killed at start are deleted at the next start; fields
  named `keys` or `api_keys` are redacted.
- Docker: the image builds again; its tests also read `deploy/dev/config.yaml`, now the second file of `deploy/` let
  into the build context, and only into the build stages.
- Configuration: a file that starts with two byte order marks is refused, so that YAML no longer drops the first
  character of each line and turns commented lines, a password among them, into keys; any U+FEFF but a single one
  at the start is refused, with its line and column, in the configuration file and in secret files, whose single
  leading mark is now dropped. `config check` aligns its table on values of up to 80 characters and writes through a
  buffer, so a long list no longer pads every line (a 64 KB file gave 2.3 MB of text, now 51 KB).
- Logs: a record is charged the memory the allocator really hands out for it, so a full queue never holds more than
  its limit; each queue holds its full capacity of typical records (a line of up to 450 bytes with up to 10 fields),
  and larger records are dropped and counted when the memory fills; more secret names are redacted (`privkey`,
  `tsigkey`, `APIkey`, `key1`, `pem`, `pw`, `recovery_code`), and names that only describe a secret are shown
  (`key_file`, `key_algorithm`, `auth_method`, `token_expires`, `private_ip`); a line cut by the last write on the
  standard output is ended.
- Docker and Git: more copies of secrets and data stay out of Git and of the build context, in any case: database
  copies (`udns.db.1`, `udns.db-20261212`, `x.sqlite.old`, `x.db.gz`), certificate and key store copies
  (`x.crt.old`, `x.jks.old`, `x.kdbx.old`), DNSSEC private keys of BIND (`*.private`), editor copies (`*~`, `*.swp`),
  `.envrc`, `.env-*`, `*.env` and `*backup*` archives. In `cmd/`, `internal/` and `web/src/`, code files named like
  a key (`id_rsa.go`, `x.pem.ts`) and the code files of folders named `secrets` or `logs` (`web/src/pages/logs/`) are
  no longer ignored and reach the build. `make dev-up` and `make dev-down` are the documented way to run the
  development group.
- Signals and configuration: `SIGTERM` or `SIGINT` during the start of `serve` now ends every wait of the start, such
  as the lookup of a host name in `metrics.listen` on a DNS server that does not answer (19 s after the signal
  before, now at once), and the server ends with exit code 0; a shutdown request has a channel of its own and is no
  longer lost behind a burst of `SIGHUP`, which now merge into one reload; the text on `SIGHUP` now says that it ends
  the process in the first milliseconds, before `serve` subscribes to it. A value of a key that is not secret, and
  the path of the configuration file, no longer accept invisible characters (U+FEFF, U+200B to U+200D, U+2060,
  U+00AD, U+180E), also from a variable or an escape; a character that YAML does not allow is placed on the right
  line with any line break; the tag `!` and a `%YAML` directive other than `1.1` get messages of their own.
- Logs: the start deletes only empty `.write-check-` files left by an interrupted folder check, so a file with that
  prefix and content stays; a symbolic link put in place of a log file while it is open is rotated as a link, counted
  with its own size and deleted at the next cleanup, never its target; the log package builds only where
  `O_NOFOLLOW` exists, instead of following links elsewhere.
- Docker: the image builds again; the tests of the logs read `docs/logging.md`, now the only file of `docs/` let
  into the build context, and only into the build stages.
- Docker and Git: rotated and compressed copies of logs, profiles, tokens, dumps and SQL files (`service.log.1`,
  `service.log.gz`, `cpu.prof.1`, `x.token.old`, `x.dump.1`, `x.sql.zst`), `*backup*` archives in any format
  (`backup.tar`, `backup.tar.xz`, `backup.7z`), `.env_*`, `env.local`, `secrets.json`, `*.pkcs8` and the Emacs copies
  `#x#` and `.#x` stay out of Git and of the build context, in any case; the code files of a folder named like a
  secret (`internal/dd.key/`) now stay out of the build too, as Git already ignored them; and a folder left out only
  by the global ignore file or `.git/info/exclude` no longer comes back in `cmd/`, `internal/` and `web/src/`, except
  inside folders named `secrets` or `logs`.
- Docker and Git: logs rotated with a date (`service.log-20261212`), copies of heap snapshots (`x.heapsnapshot.1`),
  `*.sql` compressed with zip, 7z or lz4, copies of databases with an underscore (`udns.db_old`), encrypted files
  (`*.enc`, `*.age`, `*.gpg`, such as `backup.enc`) and `*backup*.asc` stay out of Git and of the build context, in
  any case; Git now ignores `.vscode/` and the local files of `.claude/` in every folder, as the build already did.
- Signals and configuration: a real failure of the start of `serve`, such as a metrics address in use, now ends
  with exit code 1, its message and its record even when `SIGTERM` or `SIGINT` came first (exit code 0 and nothing
  written before), and its message is written to a standard error that takes it; `serve -h` with a stuck standard
  output now ends on `SIGTERM` or `SIGINT`; a second signal no longer ends the process by the signal. A value that is
  not secret, the path of the configuration file and the path of a secret file now refuse every code point
  ignorable by default (format characters, variation selectors, Hangul fillers, tags); the tag `!` is refused on
  every node; a `%YAML` directive after the start of the document gets a message of its own.
- Logs: a record copies its message, field names and texts into memory of its own, so a name taken from a larger
  buffer, such as a DNS packet, no longer keeps the whole buffer in the queue; each queue holds its full capacity
  of typical queries (names of up to 100 characters) and logins; the zone of an IP address is escaped; a rotated
  file that cannot be deleted no longer keeps the others past `log.file.max_age`; more secret names are redacted
  (`passhash`, `keypair`, `token_set`, `is_token`, `proof`, `pASSWORD`, `pass` and `word` split by an invisible
  character), and facts about keys, tokens and sessions are shown (`key_path`, `key_hash`, `public_key`,
  `config_key`, `token_role`, `session_timeout`, `password_policy`).
- Logs: a long value of a field whose name is a secret, such as an `Authorization` header, no longer pushes the
  fields after it out of the line without the `truncated` mark, and is no longer copied once the name is known; the
  names shown although they have a secret word are whole names only (`key_path` and `public_key`, but not
  `master_key_path`, `api_key_hash`, `token_start`, `password_error` or `UDNS_KEY_PATH`), and `proofs` and glued
  names with two readings, such as `tokensid`, are redacted.
- Logs: the value of a field whose name is a secret is no longer copied in a record of more than 64 KiB of text even
  the first time, nor when the name is long, so such a record keeps at most 64 KiB; a record is never charged more
  than the memory limit of its queue; a record that cannot fit is dropped before its names are read.
- `serve`: a `SIGHUP` sent right after `SIGTERM` or `SIGINT` no longer reloads the configuration before the
  shutdown, and a reading that the shutdown request overtakes is dropped; `config check`: a `%YAML` directive without
  the `---` line after it, or just after `---`, gets a message of its own.
- `serve`: a `SIGHUP` that raises the log level from `debug` or `info` to `warn` or `error` logs `configuration
  reloaded` again: the record, always `info`, is written before the new level applies, or after it when only the new
  level lets `info` through; with both levels at `warn` or `error`, a reload applied leaves no record.

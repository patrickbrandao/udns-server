# Zone transfers, Secondary zones, Update Forwarding and Catalog Zones

`udns-server` interoperates with external authoritative DNS servers (such as BIND, NSD, Knot, PowerDNS, and Technitium) as both a **Primary** and a **Secondary**, and supports **Catalog Zones (RFC 9432 v2)** as both Producer and Consumer (`specs/019`, `D-0062`).

## Zone kinds

Every zone has a `kind`:

| Kind | Local editing | P2P RRset sync | Local DNSSEC signing |
|---|---|---|---|
| `primary` (default) | Yes (API, Web, CLI, MCP, DNS UPDATE) | Yes (HLC batches) | Optional (`specs/006`) |
| `secondary` | Config only (`409 zone_read_only` on RRsets/DNSSEC) | No — each node pulls independently | No (serves transferred records verbatim) |
| `catalog` (Producer) | Members, groups, and `coo` | Yes | No (RFC 9432 §4) |
| `secondary_catalog` (Consumer) | Config and `group_profiles` only | No — each node pulls and reconciles locally | No |

## Primary role (outbound transfers)

- **Secure by default:** `AXFR` and `IXFR` queries are refused (`REFUSED`) until `allow_transfer` rules (CIDR, TSIG key names, allowed transports `tcp`/`xot`/`xoq`, optional view) are configured on the zone.
- **Monotonic SOA serials:** Every committed batch on a `primary` or `catalog` zone advances the SOA serial strictly to `max(unix_seconds, previous_serial + 1)` mod 2³² (RFC 1982).
- **AXFR (RFC 5936) and IXFR (RFC 1995):** Served over TCP (`dns.listen`), XoT (`dot.listen`, RFC 9103, ALPN `dot`), and XoQ (`doq.listen`, RFC 9250, ALPN `doq`), with RFC 8945 §5.3.1 chained TSIG signatures when authenticated with TSIG. IXFR automatically condenses continuous local diffs and falls back to full AXFR whenever history is missing or larger than AXFR.
- **DNS NOTIFY (RFC 1996):** Configured via `also_notify` (`udp`/`tcp`/`dot`/`doq`, optional TSIG) and `notify_zone_ns`. Consecutive edits to the same zone are coalesced over a 5-second debounce window and retried with exponential backoff (`5s, 15s, 45s, 120s, 300s`). Manual trigger: `POST /api/v1/zones/{zone}/notify` or `udns-server zone notify <zone>`.
- **IXFR diff retention:** Local IXFR history is pruned automatically by the retention scheduler after `max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)` (`retention.ixfr_min` defaults to `24h`).

## Secondary role (inbound transfers)

- **Multi-master cluster model:** Zone configuration (`primaries`, `allow_notify`, `allow_transfer`, `zonemd_validation`, `update_forwarding`, `minimum_refresh`, and SOA timer bounds `min_refresh`/`max_refresh`/`min_retry`/`max_retry`/`min_expire`/`max_expire`) synchronizes across the P2P group; transferred RRsets and operational timers (`Refresh`, `Retry`, `Expire`) stay strictly local on each node so every server pulls independently and survives network partitions.
- **Bounded SOA timers & jitter:** `Refresh`, `Retry`, and `Expire` values from upstream SOA records are clamped to configurable `[min, max]` bounds (global `transfer.min_*`/`max_*` or per-zone overrides) and scheduled with `[90%, 100%]` jitter to avoid synchronized refresh storms.
- **IXFR→AXFR negative cache:** When a primary refuses IXFR (`NOTIMP`/`REFUSED`/`FORMERR`) or falls back to AXFR twice consecutively for a `(zone, primary)` pair, the Secondary caches the fallback in memory for `transfer.ixfr_fallback_ttl` (default `24h`) and requests AXFR directly until TTL expiry.
- **XoT pipelining & multiplexing (RFC 9103 §7):** Both client and server multiplex concurrent SOA checks and AXFR/IXFR transfers over persistent XoT TLS connections using DNS Message ID demultiplexing and atomic per-frame locking.
- **Transports & certificate pinning:** Supports `tcp`, `dot` (XoT, TLS 1.2+, ALPN `dot`), and `doq` (XoQ, TLS 1.3, ALPN `doq`), with optional `sni` and leaf `cert_sha256` pinning.
- **EDNS EXPIRE (RFC 7314):** Requests option code `9` on SOA/AXFR/IXFR queries (`expire_at = now + min(upstream_expire, SOA.Expire)`), serves remaining local expiry time to authorized tertiaries, and answers `SERVFAIL` + EDE `Expired` (19) once `expire_at` passes.
- **ZONEMD validation (RFC 8976):** `zonemd_validation` supports `disabled` (default), `warn`, and `enforce` (Simple scheme, SHA-384 / SHA-512). In `enforce` mode, missing or invalid digests are rejected without losing the previous valid snapshot.
- **Update Forwarding (RFC 2136):** Opt-in per Secondary zone via `update_forwarding` (`enabled`, `allow_cidrs`, `require_tsig`, `target_primary`, `transport` `tcp`/`dot`/`doq`, `timeout_seconds`). Supports both local TSIG verification and end-to-end TSIG passthrough; on `NOERROR`, schedules an immediate IXFR refresh.
- **Manual resync:** `POST /api/v1/zones/{zone}/resync` or `udns-server zone resync <zone>`.

## Catalog Zones (RFC 9432 v2)

- **Producer (`kind: catalog`):** Publishes `version.<cat> TXT "2"`, `<unique-id>.zones.<cat> PTR <member>.`, optional `group.<unique-id>.zones.<cat> TXT "<group>"`, and optional `coo.<cat> PTR <new-catalog>.` managed via `/api/v1/zones/{zone}/catalog-members`.
- **Consumer (`kind: secondary_catalog`):** Validates `version="2"`, reconciles member secondary zones using `group_profiles` (or default profile), handles `<unique-id>` rotation (clean AXFR) and `coo` ownership handoff, ignores non-standard `*.ext.*` extensions, and never overwrites local `primary` zones.

## Configuration and metrics

- `transfer.max_concurrent` (default `16`), `transfer.timeout` (default `30s`), `transfer.max_zone_size` (default `64MB`), `transfer.ixfr_fallback_ttl` (default `24h`), `transfer.min_refresh`/`max_refresh`/`min_retry`/`max_retry`/`min_expire`/`max_expire`, and `retention.ixfr_min` (default `24h`).
- Prometheus metrics: `udns_xfr_out_total`, `udns_xfr_in_total`, `udns_notify_sent_total`, `udns_secondary_expire_seconds`, `udns_catalog_members`, and `udns_update_forwarded_total`.

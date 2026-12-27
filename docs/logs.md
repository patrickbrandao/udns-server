# Operational Logs, Query Logging, Debug Mode and Retention

`udns-server` separates operational logging from DNS answer delivery so slow or stuck log destinations never delay DNS
responses. For the low-level JSON format, redaction rules and syslog framing, see [Logging](logging.md).

## Queues and Destinations

Logs flow through two bounded in-memory queues flushed by dedicated goroutines:

| Queue | Log types | Capacity | Memory cap |
|---|---|---|---|
| General | `service`, `query`, `debug` | 65,536 records | 64 MiB |
| Security | `security` (login, permissions, TSIG, refused sync, audit events) | 4,096 records | 4 MiB |

- Writing to a queue never blocks. When full, new records are dropped and counted in `udns_log_queue_dropped_total`
  (entry queues) and `udns_log_destination_dropped_total` (per-destination output queues).
- Every configured destination has its own output queue (`8 MiB` general, `4 MiB` security), so a slow destination never
  delays the others.
- Each log type (`log.service`, `log.query`, `log.debug`) accepts one or more destinations: `file`, `syslog`,
  `syslog-remote`, and `stdout`; `log.query` additionally accepts `dnstap`.
  - Default destinations: `service` -> `stdout`; `query` -> `file` (`query.log`); `debug` -> `file` (`debug.log`).
  - Security records follow `log.service` (or `stdout` if `log.service` is empty) and are never silently disabled.
- File destinations rotate by `log.file.max_size` (default `1GB`) and `log.file.max_age` (default `7d`). Under disk
  pressure, rotated `query.log` and `debug.log` files are purged before `service.log`.
- On shutdown (`SIGTERM` or `SIGINT`), the server flushes queued records for up to 5 seconds.

## DNS Query Logging

DNS query logging is **off by default** and records client IP addresses, so only administrators can enable it (via the
web interface, HTTP API or CLI).

| Scope | Synchronized | Deadline | How to toggle |
|---|---|---|---|
| Whole server (`query_log`) | No (local to this server) | Required, 1–72 hours | `udns-server query-log on --hours <1..72>`, `PUT /api/v1/query-log` |
| Single zone | Yes (synchronized across the group) | Optional (1–72 hours or indefinite) | `udns-server query-log on --zone <zone> [--hours <1..72>]`, `PUT /api/v1/zones/{zone}/query-log` |

- Each query record written to `query.log` contains `client`, `port`, `transport`, `zone`, `name`, `qtype`, `rcode`,
  `size`, `duration_us`, `view`, and `ecs` (privacy-truncated EDNS Client Subnet prefix, max `/24` IPv4 or `/56` IPv6,
  when ECS opt-in is enabled on the zone, or omitted/`null` otherwise). When read through the HTTP API
  (`GET /api/v1/query-log/entries`), the record type field is returned as `type` in the JSON response (matching
  `openapi.yaml`), while the underlying `query.log` file uses `qtype` to avoid colliding with the top-level log record
  `type` (`"query"`).
- Deadlines are persisted in the local database (`local_switch` for whole-server switches, `KindZone` metadata for
  per-zone switches) and **survive restarts**. When the deadline passes, the server disables logging automatically.
- When `log.query` includes `file`, administrators can inspect logged queries through `GET /api/v1/query-log/entries`
  (with optional `?zone=` filtering and cursor pagination) or in the **Logs → Logged queries** web screen. If `log.query`
  does not include `file`, that endpoint returns `409 log_unavailable`.
- **DNSTAP (`dnstap` destination, `log.query` only):** exports binary `AUTH_QUERY` and `AUTH_RESPONSE` messages using
  pure-Go Frame Streams (`fstrm`) and Protobuf wire encoding (zero external dependencies) over `unix:///path`,
  `tcp://host:port`, or `tls://host:port` (with optional custom CA and mTLS client certificates via `log.dnstap.*`).
  DNSTAP strictly obeys the same on-demand query-log governance (off by default, 72-hour cap globally, optional
  continuous opt-in per zone) and writes through a dedicated non-blocking bounded queue whose drops are reported in
  `udns_log_destination_dropped_total{destination="dnstap"}`.

## Debug Mode

Debug mode records decoded DNS requests and responses (wire summary without TSIG MACs or secrets) and HTTP API requests
and responses (excluding passwords, tokens, cookies, authorization headers and sensitive endpoint bodies).

- Off by default. Only administrators can enable it.
- Local to each server, with a mandatory expiration between 1 and 72 hours (default `1h` in the CLI).
- Persists across restarts and disables itself automatically when the deadline passes.
- Control via `udns-server debug on [--hours <1..72>]` / `udns-server debug off`, `PUT /api/v1/debug`, or the web
  interface (**Logs → Query logging and debug**).

## Audit and Access Logs

Audit and HTTP API access records are stored directly in the local SQLite database (`audit_log` and `access_log`),
independently of the in-memory log queues, and are never synchronized across servers or included in backups (sessions
and access logs are omitted from backups; audit logs are local operational history).

- **Audit log (`GET /api/v1/audit`):** records administrative actions (accounts, permissions, tokens, TSIG keys, zones,
  views, DNSSEC, servers, query-log/debug changes, MCP zone creation/deletion marked with origin `mcp`, and CLI
  operations such as `admin reset-password`, `server remove`, `backup create`, and `backup restore --zone`, marked with
  origin `cli`).
- **Access log (`GET /api/v1/access-log`):** records HTTP API (`/api/v1/...`, including requests made by the web
  interface) and MCP (`/mcp`) requests (time, account, client IP, method, route and status), without request bodies or
  credentials. Static web interface assets (`/` and `/assets/*`) are not recorded in `access_log`. Beyond the age limit
  (`retention.access`), the daily purge enforces a fixed FIFO safety cap of `1,000,000` rows, removing the oldest rows
  first.

## Daily Retention Purge

Once per day at a startup-randomized time, each server runs a local retention purge (`store.RetentionScheduler`) and
logs a `retention purge completed` summary with the number of deleted rows and files:

| Data | Default | Setting |
|---|---|---|
| Zone history and deleted-zone RRsets | `90d` | `retention.history` / `UDNS_RETENTION_HISTORY` |
| `_acme-challenge` changes in history | `7d` | `retention.acme_history` / `UDNS_RETENTION_ACME_HISTORY` |
| HTTP API (including web UI calls) and MCP access logs (excludes static web assets `/` and `/assets/*`) | `365d` or `1,000,000` rows (FIFO) | `retention.access` / `UDNS_RETENTION_ACCESS` (row cap fixed) |
| Account and server audit logs | `365d` | `retention.audit` / `UDNS_RETENTION_AUDIT` |
| Sync batches, tombstones and reserves | `7d` minimum and all peers confirmed | `retention.sync_min` / `UDNS_RETENTION_SYNC_MIN` |
| Local IXFR diff history (`local_ixfr_diff`) | `max(SOA.Refresh + SOA.Retry + 300s, retention.ixfr_min)` (`24h` minimum) | `retention.ixfr_min` / `UDNS_RETENTION_IXFR_MIN` |
| Diagnostic profiles (`pprof`) | `7d` | `retention.profiles` / `UDNS_RETENTION_PROFILES` |
| Temporary files | `24h` | fixed |

Retention purges are strictly local and never propagate deletions to other servers. Sync batches, tombstones and
reserves are preserved for any server still listed in the group that has not confirmed them; remove decommissioned
servers with `udns-server server remove <name|id>` (or via the API/web interface) so retention can reclaim old batches.

### Legal obligations and adjusting retention periods

Operators are responsible for configuring retention periods that match their legal and operational requirements:

- **Marco Civil da Internet (Brazil, Law 12.965/2014, art. 15):** commercial application providers must keep application
  access logs under confidentiality for at least **6 months**. The default `retention.access: 365d` satisfies this
  requirement; operators subject to art. 15 must not lower `retention.access` (or `UDNS_RETENTION_ACCESS`) below 6 months
  (`180d`).
- **LGPD (Brazil, Law 13.709/2018) and data minimization:** personal data (client IPs in access logs and on-demand DNS
  query logs, account user names and optional e-mail addresses) should be kept only for as long as needed for security,
  auditing, or legal compliance. Adjust `retention.access`, `retention.audit`, `retention.history`, and `log.file.max_age`
  in `config.yaml` (or the corresponding `UDNS_RETENTION_*` / `UDNS_LOG_FILE_MAX_AGE` environment variables) to match
  your retention policy, and keep DNS query logging disabled unless actively troubleshooting.

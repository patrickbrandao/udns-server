# Installation

`udns-server` ships as a single static Linux binary (`amd64` and `arm64`) and as a minimal `scratch`-based Docker image
containing the exact same binary (identical SHA-256). Every server in a group is independent, answers authoritative DNS
queries, accepts edits, and synchronizes with every other server in a full mesh.

## Choosing an installation method

| Method | Best for | Real DNS client IP | Privileges | Reference |
|---|---|---|---|---|
| **Binary + systemd** | Linux VMs and bare-metal hosts | Yes (native) | Unprivileged user `udns` with `CAP_NET_BIND_SERVICE` only | [deploy/systemd/README.md](../deploy/systemd/README.md) |
| **Docker — host network** | Containerized Linux hosts that need real DNS client IPs | Yes (native) | UID `10001`, `read_only`, `cap_drop: [ALL]` (host sysctl or `nftables`) | [deploy/examples/host-network/README.md](../deploy/examples/host-network/README.md) |
| **Docker — direct HTTPS** | Simple single-container deployment terminating TLS directly | May be rewritten by Docker NAT | UID `10001`, `read_only`, `cap_drop: [ALL]` | [deploy/examples/direct/README.md](../deploy/examples/direct/README.md) |
| **Docker — behind Traefik** | Hosts sharing ports 80/443 with an existing reverse proxy | May be rewritten by Docker NAT | UID `10001`, `read_only`, `cap_drop: [ALL]` | [deploy/examples/traefik/README.md](../deploy/examples/traefik/README.md) |

> **Source IP preservation:** When Docker forwards published ports through a bridge network, it can rewrite the client
> IP of DNS queries to the bridge gateway. If you rely on per-source DNS rate limiting or source-IP / GeoIP
> [views](views.md), prefer **systemd** or **Docker with `network_mode: host`**.

## Ports and firewall

| Service | Host default | Container default | Protocol | Exposure |
|---|---|---|---|---|
| Authoritative DNS | `53` | `2053` | UDP and TCP | Public (DNS resolvers) |
| DNS over TLS ([DoT](dot-doh.md), optional) | `853` | `2853` | TCP | Public (DoT resolvers and XoT transfers, when `dot.listen` is set) |
| DNS over QUIC ([DoQ](dot-doh.md), optional) | `853` | `2853` | UDP | Public (DoQ resolvers and XoQ transfers, when `doq.listen` is set; may share port `853`/`2853` with TCP DoT) |
| HTTP (web/API/ACME HTTP-01/DoH behind proxy) | `80` | `2080` | TCP | Public if using ACME HTTP-01 or HTTP-to-HTTPS proxy; remote sign-in over plain HTTP is refused |
| HTTPS (web/API/MCP/DoH `/dns-query`/ACME TLS-ALPN-01) | `443` | `2443` | TCP and UDP | Operators, API/MCP clients, DoH clients (TCP for HTTP/1.1 & HTTP/2; UDP for QUIC/HTTP/3 when `doh.enabled` and `doh.http3` are active) |
| Synchronization | `2054` | `2054` | TCP | **Restrict in firewall to other servers in the group** |
| Metrics and health (`/metrics`, `/healthz`, `/readyz`) | `127.0.0.1:2055` | `127.0.0.1:2055` | TCP | **Loopback only** (unauthenticated) |

**Firewall rule for port `2054`:** Synchronization uses TLS 1.3 with mutual shared-secret authentication, and you should
additionally restrict TCP port `2054` in the host or cloud firewall so only the IP addresses of the other servers in
your group can reach it. Use IP addresses (not hostnames hosted by the group itself) in `sync.advertise` and
`sync.peers`.

## HTTP and HTTPS modes

`udns-server` serves the embedded web interface at `/`, the HTTP API at `/api/v1`, the MCP server at `/mcp`, and
(when `doh.enabled: true`) DNS over HTTPS ([DoH](dot-doh.md)) at `/dns-query`. Choose one of the three supported HTTP
modes:

| Mode | TLS termination | Client IP source | Configuration |
|---|---|---|---|
| **Direct** | `udns-server` on port `443` | TCP peer address | `https.acme.enabled: true` (with `accept_terms: true`) or `https.cert_file` + `https.key_file` |
| **Redirected ports** | `udns-server` on container port `2443` (`443:2443`) | TCP peer address (if preserved by Docker) | Same as Direct; see [deploy/examples/direct/](../deploy/examples/direct/README.md) |
| **Behind a reverse proxy** (e.g. Traefik) | Reverse proxy on ports `80`/`443` | `X-Forwarded-For` from trusted proxies only | Set `http.trusted_proxies` (`UDNS_TRUSTED_PROXIES`) to the proxy subnet/IP; disable `https.listen: ""`; see [deploy/examples/traefik/](../deploy/examples/traefik/README.md) |

Security rules enforced by the server:

- Without `http.trusted_proxies`, `X-Forwarded-For` and `X-Forwarded-Proto` headers are completely ignored.
- With `http.trusted_proxies`, the client IP is the rightmost address in `X-Forwarded-For` that is not a trusted proxy;
  `X-Forwarded-Proto` follows the same trust check.
- Sign-in and authenticated requests (web session cookies or Bearer API/MCP tokens) are refused with `403
  insecure_connection` over unencrypted HTTP, except from host loopback (`127.0.0.1`/`::1`) without forwarding headers
  or from a trusted proxy reporting `X-Forwarded-Proto: https`.

### Server HTTPS certificate

- **Automatic ACME:** Set `server.name` to the public hostname of the server, set `https.acme.enabled: true` and
  `https.acme.email`, and explicitly set `https.acme.accept_terms: true` after reviewing the issuer's terms of service.
  `udns-server` completes HTTP-01 (on `http.listen`) or TLS-ALPN-01 (on `https.listen`), stores state under
  `<data_dir>/acme/` (`0700`/`0600`), and renews automatically when one third of the validity remains. If a renewal
  fails, the current certificate stays active and a warning appears in the web interface, `/status`, logs and `/metrics`.
- **Certificate files:** Set `https.cert_file` and `https.key_file` (readable by user `udns` or UID `10001`). The server
  detects file updates automatically without restarting and reloads immediately on `SIGHUP`.

## Installing with systemd (host)

See [deploy/systemd/README.md](../deploy/systemd/README.md) for the complete command-by-command procedure. In summary:

1. Verify the release binary with `SHA256SUMS` and install it at `/usr/local/bin/udns-server` (`0755`, `root:root`).
2. Create the unprivileged system user `udns`, `/etc/udns/server` (`0750`, `root:udns`), and `/var/lib/udns/server`
   (`0700`, `udns:udns`).
3. Create `/etc/udns/server/config.yaml` (starting from [deploy/examples/config.yaml](../deploy/examples/config.yaml))
   and secret files (`group.secret`, `backup.key`, and temporary `admin.password` on the first node) with mode `0600`
   owned by `udns:udns`.
4. Validate with `sudo -u udns /usr/local/bin/udns-server config check --config /etc/udns/server/config.yaml`.
5. Install [deploy/systemd/udns-server.service](../deploy/systemd/udns-server.service) to
   `/etc/systemd/system/udns-server.service`, run `systemctl daemon-reload`, and start with
   `systemctl enable --now udns-server`.

## Installing with Docker

See [Docker](docker.md) for image details and the three production Compose examples:

- **Direct HTTPS (published ports):** [deploy/examples/direct/](../deploy/examples/direct/README.md)
- **Behind Traefik reverse proxy:** [deploy/examples/traefik/](../deploy/examples/traefik/README.md)
- **Host networking (preserves DNS client IPs on Linux):** [deploy/examples/host-network/](../deploy/examples/host-network/README.md)

Every production Compose example enforces the hardened limits of `specs/003` across every service (`1` CPU, `256m`
memory with no swap, `256` PIDs, `nofile` `4096`/`8192`, `read_only: true`, non-root UID `10001`, `cap_drop: [ALL]`,
`no-new-privileges:true`, `ipc: none`, zeroed IPC sysctls, read-only `/dev/mqueue`, `local` log driver with `3 x 10m`
rotation, and no Docker socket mount) and requires all secrets via `${VAR:?message}` with no defaults.

## First administrator and forming a group

### 1. Start the first server

1. Generate the shared group secret once (`udns-server group secret`) and the backup key (`openssl rand -hex 32`). Store
   copies of both secrets in an external secret manager.
2. On the **first server only**, start with empty data, `sync.new_group: true`, `sync.group_secret`, `sync.advertise`,
   `admin.username`, and a temporary `admin.password` (12 to 128 characters, not a common password).
3. Open `https://<server.name>/` in a browser, sign in as the first administrator, and **change the password** (the
   session cannot perform any other action until the password is changed).
4. **Remove** `admin.username`, `admin.password` (or `admin.password_file` / `first-admin.env`) and `sync.new_group:
   true`, then restart the server. Leaving initial administrator credentials set logs a warning on every start.

### 2. Join additional servers

On each additional server (with empty data):

1. Set the **same** `sync.group_secret` (and a `backup.key`).
2. Set `server.name` and `sync.advertise` to this server's hostname and `ip:2054`.
3. Set `sync.peers` to one or more existing servers (`ip:2054`). Leave `sync.new_group` as `false` and do **not** set
   `admin.*`.
4. Start the server. It begins in the `waiting` state (`SERVFAIL` on DNS, `503` on `/readyz` and API) until its full
   initial copy completes, then automatically transitions to `synchronized` and joins the full mesh.

See [Synchronization](sync.md) for peer states, secret rotation via `SIGHUP`, and removing retired servers.

## Automatic memory limit (`GOMEMLIMIT`)

On Linux, `udns-server` inspects its cgroup memory limit automatically (both in Docker containers with `mem_limit` and
in systemd units with `MemoryMax`) and sets Go's soft memory limit (`GOMEMLIMIT`) to **five eighths (62.5%)** of the
cgroup limit — for example, `160 MiB` inside a `256 MB` container or systemd unit — leaving headroom for SQLite, OS page
cache, and network buffers so the kernel OOM killer does not terminate the process.

- Setting `GOMEMLIMIT` explicitly in the environment overrides the automatic calculation.
- The effective limit is logged in the `started` event as `memory_limit_bytes`.
- DNSSEC signing automatically checks available memory against the limit and refuses operations whose signatures would
  not fit rather than crashing (see [DNS protocol](dns.md#when-the-memory-is-not-enough) and
  [Performance](performance.md)).
- If you host a large number of DNSSEC-signed zones, increase `MemoryMax` (systemd drop-in) or `CONTAINER_MEM_LIMIT`
  (Docker Compose, keeping `memswap_limit` equal to `mem_limit`).

## Rolling upgrades without DNS downtime

Neighboring minor versions interoperate on the synchronization protocol
([Synchronization](sync.md#version-compatibility)). Always upgrade **one server at a time**:

1. Verify the new binary checksum (`SHA256SUMS`) or pull the new pinned image tag (`CONTAINER_VERSION`).
2. Upgrade and restart a single server:
   - **systemd:** atomically replace `/usr/local/bin/udns-server` and run `sudo systemctl restart udns-server`.
   - **Docker Compose:** update `CONTAINER_VERSION` in `.env` and run `docker compose pull && docker compose up -d`.
3. Wait until the upgraded server passes `udns-server healthcheck` and reports `synchronized` with all peers in
   `udns-server status` (or `GET /api/v1/servers`).
4. Proceed to the next server in the group. Because `udns-server` drains in-flight queries on `SIGTERM` (within 10 s)
   and the remaining servers keep answering authoritatively, resolvers experience zero DNS downtime across the group.

## Backups and recovery

Automatic daily encrypted backups run only when `backup.key` (`UDNS_BACKUP_KEY`) is configured (without it, `/status`
and logs report `backup_disabled`).

- Keep `backup.key`, `sync.group_secret`, and your `config.yaml` / `.env` **outside the server**: backup files never
  contain them, and a backup cannot be verified or restored without `backup.key`.
- Configure S3-compatible off-site storage (`backup.s3.*`) so copies survive full host loss.
- Periodically test a backup copy with `udns-server backup verify <file>` (zero-write verification).
- See [Backup and restoration](backup.md) for single-zone (`--zone`) and full-group (`--new-group`) recovery procedures.

## Production checklist

- [ ] Binary checksum verified against `SHA256SUMS` (or container image pinned to an explicit version / digest).
- [ ] Running unprivileged (`udns` user in systemd or UID `10001` with `read_only: true` and `cap_drop: [ALL]` in Docker).
- [ ] Configuration and secret files have mode `0600`, data directory has mode `0700`, and no secrets are committed to Git.
- [ ] `udns-server config check` succeeds with no errors.
- [ ] Firewall restricts TCP `2054` to group peers only; port `2055` is bound strictly to `127.0.0.1`.
- [ ] HTTPS is enabled directly (ACME or PEM files) or terminated by a reverse proxy listed in `http.trusted_proxies`.
- [ ] First administrator password was changed on first login and temporary `admin.*` / `first-admin.env` credentials were removed.
- [ ] Every server in the group reports `synchronized` in `udns-server status` and passes `udns-server healthcheck`.
- [ ] `backup.key` is configured, backed up safely outside the server, and S3 off-site uploads (if used) succeed without `backup_failed` warnings.
- [ ] Monitoring scrapes `http://127.0.0.1:2055/metrics` and alerts on `udns_ready`, `udns_sync_state`, `udns_tls_cert_renewal_failing`, and `udns_backup_failures_total`.

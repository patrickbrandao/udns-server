# udns-server

Open source, authoritative-only DNS server in a single Go binary. Every server is independent, accepts changes and
keeps a synchronized copy of all zones.

> **Status:** `0.20.0` (phases F1–F23 of the [plan](specs/PLAN.md) complete, post-F23 4-front security audit clean). Multi-master synchronization, multi-algorithm
> DNSSEC (including on-the-fly RFC 4470 Minimally Covering NSEC for dynamic zones), automatic zone and per-record TLS
> certificates (ACME `dns-01`/`dns-account-01`/`dns-persist-01`, ARI RFC 9773, internal iterative delegation/CAA probe,
> and `udns-server cert pull`), full classical and Post-Quantum (PQC: ML-DSA, SLH-DSA, ML-KEM, X-Wing, Composite
> ML-DSA) private key vault alongside DNSSEC/TSIG/TLS/`master.key` management, O(1) dynamic `$GENERATE` forward ↔ reverse
> synthesis, ACME DNS-01, self-ACME HTTPS, source-IP/GeoIP/ECS views, Weighted Round Robin, reusable Record Groups,
> multi-tenancy and granular per-zone/view/group permissions, DoT/DoH (HTTP/1.1, HTTP/2, HTTP/3)/DoQ, Primary/Secondary
> zone transfers (AXFR/IXFR/NOTIFY/XoT/XoQ) and Catalog Zones, edge DNS firewall, universal zone import/export, advanced
> web/API/MCP navigation (All-mode virtualized pagination, lazy WAI-ARIA Domain Tree, and global RE2 cross-zone search),
> CLI, pure-Go DNSTAP, encrypted backups and production deployment tooling (systemd `Type=notify` and Docker Compose)
> are implemented.

## Features

- Authoritative DNS over UDP and TCP for forward and reverse zones (in-project DNS implementation with no external DNS
  library), full active RFC RRtype coverage (including `DNAME`, `ZONEMD`, `SVCB`/`HTTPS` with auto-hints, `DSYNC`,
  `HHIT`, `BRID`, `NXNAME`, and RFC 3597 `TYPEnnn`), EDNS extensions (`EDE` RFC 8914, `EXPIRE` RFC 7314, `Zone Version`
  RFC 9660, `Report Channel` RFC 9567, `Padding` RFC 7830/8467), semantic Response Rate Limiting (RRL), edge DNS
  firewall (`dns.firewall` silent drop by CIDR/QTYPE/QNAME), PROXY Protocol v1/v2, `confine-to-zone` isolation, and
  Linux data-plane tuning (`SO_REUSEPORT`, `recvmmsg`/`sendmmsg`, `IP_FREEBIND`, `TCP_FASTOPEN`) ([DNS protocol](docs/dns.md))
- [DNS over TLS (DoT), DNS over HTTPS (DoH) and DNS over QUIC (DoQ)](docs/dot-doh.md): RFC 7858 over TLS 1.2+, RFC 8484
  at `/dns-query` over HTTP/1.1, HTTP/2 and HTTP/3 (RFC 9114 with `Alt-Svc`), and RFC 9250 over QUIC/UDP sharing the
  server's live TLS certificate with zero-downtime hot-reload
- [Views and GeoIP](docs/views.md): split-horizon authoritative views matched by client source IP/CIDR, operator-provided
  GeoIP MMDB country database, opt-in privacy-truncated EDNS Client Subnet (ECS, RFC 7871) for public views, and
  Weighted Round Robin (`A`/`AAAA`)
- [DNSSEC](docs/dnssec.md): multi-algorithm CSK signing (`RSASHA256`, `RSASHA512`, `ECDSA P-256`, `ECDSA P-384`,
  `Ed25519`, `Ed448`), DS SHA-256/SHA-384, automatic signing and renewal, guided CSK and algorithm rollover
  (RFC 6781/7583), NSEC and incremental NSEC3, on-the-fly signing with RFC 4470 Minimally Covering NSEC (White Lies)
  for zones with dynamic `$GENERATE` or `Auto-PTR` synthesis (with sharded LRU cache and anti-*water-torture* rate
  limiting), plus pre-signed zone serving for Secondary zones
- [Zone transfers, Secondary zones and Catalog Zones](docs/transfers.md): AXFR, IXFR (with monotonic SOA serials and
  negative fallback cache), DNS NOTIFY, XoT (RFC 9103 with pipelining), XoQ (RFC 9250), Secondary zones with SOA timer
  clamping/jitter and ZONEMD validation, Update Forwarding, and Catalog Zones Producer/Consumer (RFC 9432 v2)
- Zone productivity and automation: universal import/export (BIND RFC 1035 and Route 53, Cloudflare, GCP, Azure,
  Technitium JSON), per-RRset comments, disable flags and `ExpiryTtl`, zone clone, zone aliases and templates, dynamic
  O(1) `$GENERATE` (BIND range modifiers + IPv4/IPv6 CIDR blocks with bidirectional forward ↔ reverse `linked_pair`,
  explicit-record override precedence and `suppress_paired_override`), dynamic Auto-PTR, granular DNS UPDATE policies,
  and HTTP DDNS
- [Multi-server synchronization](docs/sync.md): full-mesh multi-master replication over TLS 1.3 with shared-secret authentication, hybrid logical clock ordering, zero-downtime secret rotation and rolling upgrades
- [ACME DNS-01 and DNS UPDATE](docs/acme.md): automated `_acme-challenge` updates via scoped API tokens and RFC 2136 DNS UPDATE with TSIG
- [Zone & record TLS certificates and PQC key vault](docs/zone-certificates.md): multi-provider ACME `dns-01`/`dns-account-01`/`dns-persist-01` (EAB, ACME Profiles, ARI RFC 9773, internal iterative delegation resolver and RFC 8659 CAA evaluator), manual upload, versioned 5-year history (`90d`–`30y`), classical + PQC asymmetric suite (ML-DSA RFC 9881, SLH-DSA RFC 9909, ML-KEM RFC 9935, X-Wing, Composite ML-DSA RFC 10073, JWS RFC 9964, RSA 2048–16384, ECDSA, Brainpool, Ed25519/Ed448, X25519/X448), P2P `v5 ↔ v4` cluster election/sync, configurable download policy, and `udns-server cert pull`
- Server HTTPS/DoT/DoQ certificates by PEM file (auto-reloaded) or built-in ACME (HTTP-01 and TLS-ALPN-01)
- [HTTP API](docs/api.md) (OpenAPI 3.1 contract with numbered/`All` pagination, lazy `/tree*` domain navigation, global
  RE2 `/search/records`, and optional Unix domain socket), embedded [web interface](docs/web-interface.md) (virtualized
  `All` mode, WAI-ARIA Domain Tree, `/` / `Ctrl+K` global search with deep-link highlighting), [MCP server](docs/mcp.md)
  (51 tools) and [command line](docs/cli.md) (`zone import/export/check/mem/resync/notify/generate`, `group`,
  `completion bash|zsh`, pure-Go `sd_notify`)
- [Accounts and access](docs/accounts.md): global `administrator` and zone-scoped `editor` and `viewer` roles, Argon2id passwords, web sessions and scoped API tokens
- Zone history with dry-run comparison and point-in-time restoration ([Storage](docs/storage.md))
- [Encrypted backups and restoration](docs/backup.md): daily AES-256-GCM backups locally and to S3-compatible storage, with single-zone and full-group recovery
- [Operational logs, query logging and debug mode](docs/logs.md) (with NDJSON/CSV query-log export and pure-Go DNSTAP over Unix/TCP/TLS) plus Prometheus [metrics and health](docs/metrics.md) (with `inhibit_zero`)

Recursion and caching are out of scope.

## Installing and running

For production deployments (Linux systemd unit and hardened Docker Compose examples for direct HTTPS, behind Traefik,
and host networking), see [Installation](docs/installation.md) and [Docker](docs/docker.md).

To build and try a single server locally with Go and the Node.js version in `web/.nvmrc`:

```sh
(cd web && npm ci && npm run build)
go build ./cmd/udns-server
UDNS_DATA_DIR=./data UDNS_DNS_LISTEN=127.0.0.1:2053 UDNS_HTTP_LISTEN=127.0.0.1:2080 UDNS_HTTPS_LISTEN= UDNS_SYNC_LISTEN= \
  UDNS_SYNC_NEW_GROUP=true UDNS_ADMIN_USERNAME=admin UDNS_ADMIN_PASSWORD='choose a long phrase' ./udns-server serve
```

Open `http://127.0.0.1:2080/` and sign in. The password has to be changed at the first access. From another machine the
sign-in needs [HTTPS](docs/web-interface.md#opening-it) or a trusted reverse proxy. For a local three-server
synchronized Docker group, run `make dev-up` (see [Development group](deploy/dev/README.md)).

## Project documents

Specifications are written in Portuguese.

- [Specification index](specs/INDEX.md)
- [Plan](specs/PLAN.md)
- [Decisions](specs/decisions/HISTORY.md)
- [Rules for agents and contributors](AGENTS.md)
- [User documentation](docs/README.md)
- [Changelog](CHANGELOG.md)

## License

[Apache License 2.0](LICENSE)

The binary and the Docker image include the license of `udns-server` and the third-party notices for every Go package,
embedded data file and web interface module that enters the build: run `udns-server licenses` or read `/LICENSES` inside
the image.

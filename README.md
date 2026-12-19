# udns-server

Open source, authoritative-only DNS server in a single Go binary. Every server is independent, accepts changes and
keeps a synchronized copy of all zones.

> **Status:** `0.3.11` (phases F1–F7 of the [plan](specs/PLAN.md) complete). Multi-master synchronization, DNSSEC, ACME
> DNS-01, self-ACME HTTPS, source-IP and GeoIP views, DNS over TLS (DoT), DNS over HTTPS (DoH), web interface, HTTP API,
> MCP server, CLI, encrypted backups and production deployment tooling (systemd and Docker Compose) are implemented.

## Features

- Authoritative DNS over UDP and TCP for forward and reverse zones (in-project DNS implementation with no external DNS library), with per-source rate limiting against abuse ([DNS protocol](docs/dns.md))
- [DNS over TLS (DoT) and DNS over HTTPS (DoH)](docs/dot-doh.md): RFC 7858 over TLS 1.2+ and RFC 8484 at `/dns-query` sharing the server's live TLS certificate
- [Views and GeoIP](docs/views.md): split-horizon authoritative views matched by client source IP/CIDR and operator-provided GeoIP MMDB country database
- [DNSSEC](docs/dnssec.md): ECDSA P-256 keys, automatic signing and renewal, guided key rollover, NSEC3 and NSEC
- [Multi-server synchronization](docs/sync.md): full-mesh multi-master replication over TLS 1.3 with shared-secret authentication, hybrid logical clock ordering, zero-downtime secret rotation and rolling upgrades
- [ACME DNS-01 and DNS UPDATE](docs/acme.md): automated `_acme-challenge` updates via scoped API tokens and RFC 2136 DNS UPDATE with TSIG
- Server HTTPS/DoT certificates by PEM file (auto-reloaded) or built-in ACME (HTTP-01 and TLS-ALPN-01)
- [HTTP API](docs/api.md) (OpenAPI 3.1 contract), embedded [web interface](docs/web-interface.md), [MCP server](docs/mcp.md) and [command line](docs/cli.md)
- [Accounts and access](docs/accounts.md): global `administrator` and zone-scoped `editor` and `viewer` roles, Argon2id passwords, web sessions and scoped API tokens
- Zone history with dry-run comparison and point-in-time restoration ([Storage](docs/storage.md))
- [Encrypted backups and restoration](docs/backup.md): daily AES-256-GCM backups locally and to S3-compatible storage, with single-zone and full-group recovery
- [Operational logs, query logging and debug mode](docs/logs.md) plus Prometheus [metrics and health](docs/metrics.md)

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

# udns-server

Open source, authoritative-only DNS server in a single Go binary. Every server is independent, accepts changes and
keeps a synchronized copy of all zones.

> **Status:** early development (phase F2 of the [plan](specs/PLAN.md)). One server works by itself; servers do not
> synchronize yet. The versions before 0.1.0 are for trying, not for real domains.

## What works today

- Authoritative DNS over UDP and TCP for forward and reverse zones, with a limit of answers against abuse
- [DNSSEC](docs/dnssec.md): keys, signatures, renewal, change of key, NSEC3 and NSEC
- [HTTP API](docs/api.md), with a contract in OpenAPI 3.1
- [Web interface](docs/web-interface.md), inside the binary; some screens still wait for their part of the API
- [Accounts](docs/accounts.md) with permissions for each zone, and tokens
- History of the changes, with restoration, through the API
- [Command line](docs/cli.md), [logs](docs/logging.md) and [metrics](docs/metrics.md)

## Planned for the first release (0.1.0)

- Multi-server synchronization with no primary, where every server accepts changes
- ACME DNS-01 through the API and through DNS UPDATE with TSIG
- The certificate of the server itself by ACME
- MCP server, encrypted backups and the rest of the command line

Later: views by source IP and by country, DNS over TLS and DNS over HTTPS.

Recursion and caching are out of scope.

## Trying it

With Go and the Node.js of `web/.nvmrc`, for Linux or macOS:

```sh
(cd web && npm ci && npm run build)
go build ./cmd/udns-server
UDNS_DATA_DIR=./data UDNS_DNS_LISTEN=127.0.0.1:2053 UDNS_HTTP_LISTEN=127.0.0.1:2080 UDNS_HTTPS_LISTEN= UDNS_SYNC_LISTEN= \
  UDNS_SYNC_NEW_GROUP=true UDNS_ADMIN_USERNAME=admin UDNS_ADMIN_PASSWORD='choose a long phrase' ./udns-server serve
```

Open `http://127.0.0.1:2080/` and sign in. The password has to be changed at the first access. From another machine the
sign-in needs [HTTPS](docs/web-interface.md#opening-it). With Docker, see [Docker](docs/docker.md).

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

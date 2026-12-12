# udns-server

Open source, authoritative-only DNS server in a single Go binary. Every server is independent, accepts changes and
keeps a synchronized copy of all zones.

> **Status:** early development. The foundation is being built (phase F0 of the [plan](specs/PLAN.md)): so far there
> is a binary with the `version` command, the configuration reader and the web interface skeleton. The server does not
> answer DNS queries yet, and there is no release to install. The features below are planned, not available.

## Planned for the first release (0.1.0)

- Authoritative DNS over UDP and TCP for forward and reverse zones
- DNSSEC, signed by every server
- Multi-server synchronization with no primary
- ACME DNS-01 through the API and through DNS UPDATE with TSIG
- Web interface, HTTP API, command line and MCP server
- Accounts with per-zone permissions, change history and encrypted backups

Later: views by source IP and by country, DNS over TLS and DNS over HTTPS.

Recursion and caching are out of scope.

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

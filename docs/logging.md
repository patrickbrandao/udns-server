# Logging

The server writes its logs as JSON, one record per line, and sends them to one or more destinations: files, the
local syslog, a remote syslog server and the standard output. Logging never slows down DNS answers: when a
destination is slow or unreachable, records are dropped and counted instead.

## Record format

Every record has these fields, followed by fields of its own:

| Field | Content |
|---|---|
| `time` | time of the record, in UTC, with microseconds |
| `level` | `debug`, `info`, `warn` or `error` |
| `type` | `service`, `query`, `debug` or `security` |
| `msg` | message |
| `server` | name of the server (`server.name`) |

```json
{"time":"2026-12-11T12:00:00.123456Z","level":"info","type":"service","msg":"started","server":"ns1","version":"0.1.0"}
```

Durations are numbers of milliseconds, in fields ending in `_ms`. A field that repeats one of the names above is
written with a `_` prefix. Values of fields whose name ends in `password`, `passwd`, `secret`, `token`,
`authorization`, `cookie`, `private_key` or `api_key` are always written as `[redacted]`.

## Record types

| Type | Content | Destinations, by default |
|---|---|---|
| `service` | start, stop, errors and state of the server | `log.service`: standard output |
| `query` | DNS queries, when the query log is on | `log.query`: file |
| `debug` | requests and answers, when debug mode is on | `log.debug`: file |
| `security` | logins, permissions, TSIG, refused synchronization and audit | same as `service` |

`log.level` (`info` by default) filters service records only. Query and debug records are turned on and off by
themselves, and security records are always written.

## Destinations

Each of `log.service`, `log.query` and `log.debug` takes a list of destinations: `file`, `syslog`,
`syslog-remote` and `stdout`. An empty list turns that type off.

### Files

Files are written in `log.file.dir` (`logs/` in the data folder), one per type: `service.log` (with the security
records), `query.log` and `debug.log`. They are readable only by the service user (permission 0600), because query
logs hold the IP addresses of clients.

The server rotates and deletes the files by itself, within two limits that apply to all log files together:

- `log.file.max_size` (`1GB`): the files never use more than this. When a new record would pass the limit, the
  oldest rotated file is deleted.
- `log.file.max_age` (`7d`): a rotated file is deleted when its oldest record reaches this age.

A file is rotated when it reaches a tenth of `max_size`, or a seventh of `max_age` (one day, by default). The
rotated file is named after the time of its oldest record, in UTC, such as
`query-20261211T120000.000000000Z.log`. At start, files left by an earlier run are rotated and count towards
the limits.

### Local syslog

Records go to the system syslog socket (`/dev/log`, `/var/run/syslog` or `/var/run/log`), tagged `udns-server`,
with the JSON record as message. Security records use the `authpriv` facility; the others use `daemon`.

### Remote syslog

`log.syslog.address` sets the server, with one of three transports:

| Address | Transport | Default port |
|---|---|---|
| `udp://host[:port]` | one message per datagram (RFC 5426) | 514 |
| `tcp://host[:port]` | octet counting (RFC 6587) | 514 |
| `tls://host[:port]` | TLS 1.2 or later, octet counting (RFC 5425) | 6514 |

Messages follow RFC 5424: the host name is the server name, the application is `udns-server`, the message ID is
the record type and the message is the JSON record. With TLS, the server certificate is verified with the system
roots.

The server connects on the first record. If the connection fails, records are dropped and the server tries again
after a pause that grows from 1 to 30 seconds. An unreachable syslog server never stops the server from starting.

### Standard output

One JSON line per record. Under systemd or Docker, the journal or the Docker log driver keeps them.

## Queues and dropped records

Records wait in memory before they are written:

- the general queue, with 65,536 records, for service, query and debug records;
- the security queue, with 4,096 records, so that a flood of queries cannot push security records out;
- one queue per destination, so that a slow destination does not delay the others.

When a queue is full, new records are dropped and counted, per queue and per destination. Records lost because a
destination failed are counted too. A growing count means that a destination is too slow or unreachable.

On shutdown, the server writes the records still waiting for up to 5 seconds.

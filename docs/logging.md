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

Durations are numbers of milliseconds, in fields ending in `_ms`. Field names are unique in a record: a field that
repeats one of the names above, or `truncated`, is written with a `_` prefix (`_msg`), and a field that repeats an
earlier one gets a numbered suffix (`user`, `user_2`, `user_3`).

Values of fields that name a secret are always written as `[redacted]`. Names are compared in any case and without
`-`, `_`, `.` and spaces, so `Private-Key`, `private_key` and `privateKey` are the same. A name is secret when it
ends in `password`, `passwd`, `passphrase`, `pwd`, `secret`, `secrets`, `token`, `tokens`, `authorization`,
`bearer`, `cookie`, `cookies`, `session`, `session_id`, `csrf`, `key`, `credential` or `credentials`
(which covers `api_key`, `x-api-key`, `tsig_key` and the like), or contains `password`, `passwd`, `passphrase`,
`private_key`, `secret_key` or `credential` (such as `password_hash`). This is a safety net: the server never logs
secrets on purpose.

A record is at most 64 KiB long. A longer one is cut: its last string value is shortened, the fields after it are
left out, and `"truncated":true` is added at the end, so the line is still valid JSON. Destinations with a smaller
limit, such as syslog over UDP, cut records the same way.

## Record types

| Type | Content | Destinations, by default |
|---|---|---|
| `service` | start, stop, errors and state of the server | `log.service`: standard output |
| `query` | DNS queries, when the query log is on | `log.query`: file |
| `debug` | requests and answers, when debug mode is on | `log.debug`: file |
| `security` | logins, permissions, TSIG, refused synchronization and audit | same as `service` |

`log.level` (`info` by default) filters service records only. Query and debug records are turned on and off by
themselves, and security records are always written: when `log.service` is empty, they go to the standard output.

## Destinations

Each of `log.service`, `log.query` and `log.debug` takes a list of destinations: `file`, `syslog`,
`syslog-remote` and `stdout`. An empty list turns that type off.

### Files

Files are written in `log.file.dir` (`logs/` in the data folder), one per type: `service.log` (with the security
records), `query.log` and `debug.log`. They are readable only by the service user (permission 0600), because query
logs hold the IP addresses of clients.

The server rotates and deletes the files by itself, within two limits that apply to all log files together:

- `log.file.max_size` (`1GB`): the files never use more than this. When a new record would pass the limit, rotated
  files are deleted: first the oldest query and debug files, then the oldest service files, so that a flood of
  queries does not delete the security records.
- `log.file.max_age` (`7d`): a rotated file is deleted when its oldest record reaches this age.

The limits hold even when the server cannot rotate or delete files, such as in a read-only folder: it keeps writing
to the current file while the limits allow, tries to rotate again every second, and counts the records that do not
fit as failed. When a write fails, such as on a full disk, the records that were not written count as failed, and a
line cut in the middle is removed from the file.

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

Over UDP, a message is at most 2048 bytes, the size that every syslog server should accept (RFC 5426); longer
records are cut, with the `truncated` mark. The local syslog socket takes records whole, unless the system refuses
them as too long: then the server halves the message size, down to 480 bytes, and cuts the records to fit.

The server connects on the first record. If the connection fails, records are dropped and the server tries again
after a pause that grows from 1 to 30 seconds. A message refused as too long, or a datagram dropped because the
receiver is busy, loses only that record and does not count as a connection failure. An unreachable syslog server
never stops the server from starting.

### Standard output

One JSON line per record. Under systemd or Docker, the journal or the Docker log driver keeps them.

## Queues and dropped records

Records wait in memory before they are written:

| Queue | Records | Memory |
|---|---|---|
| general: service, query and debug records | 65,536 | 16 MiB |
| security, so that a flood of queries cannot push security records out | 4,096 | 4 MiB |
| per destination, general records, so that a slow destination does not delay the others | 8,192 | 2 MiB |
| per destination, security records | 4,096 | 2 MiB |

When a queue is full, in records or in memory, new records are dropped and counted, per queue and per destination.
With every destination stuck, the queues hold at most 36 MiB. A record counts as written only once it reaches its
destination; records lost because a destination failed, was unreachable or reached its limits count as failed. A
growing count means that a destination is too slow or unreachable.

On shutdown, the server writes the records still waiting for up to 5 seconds. Records still waiting after that are
counted as dropped, and the destinations are closed.

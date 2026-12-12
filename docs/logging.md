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
earlier one gets a numbered suffix (`user`, `user_2`, `user_3`). Invalid UTF-8 and the character U+FFFD are both
written as `\ufffd`, so two names that read the same are always told apart.

Values of fields that name a secret are always written as `[redacted]`. Redaction goes by the name of the field
only: a secret put in a field with an innocent name, such as `value`, `header`, `url` or `error`, is written as it
is. Whoever adds a record is responsible for never putting a secret in such a field.

Names are compared word by word, in any case: words are separated by any character other than a letter or a digit,
and by a change of case, so `Private-Key`, `private_key` and `privateKey` are the same two words. A change of case
after an acronym is read in two ways, and the name is redacted when either reading makes it a secret: `APIKey` and
`APIkey` are both `api` and `key`, and `SESSIONid` is `session` and `id`; a lone `s` stays with the acronym
(`IDs`). Digits at the end of a word are ignored: `key1` is `key`. A name is secret when one of its words:

- is `password`, `passwords`, `passwd`, `passphrase`, `passcode`, `pwd`, `pw`, `pass`, `secret`, `secrets`,
  `token`, `tokens`, `authorization`, `auth`, `bearer`, `cookie`, `cookies`, `session`, `sessions`, `sessionid`,
  `sid`, `csrf`, `xsrf`, `credential`, `credentials`, `cred`, `creds`, `jwt`, `otp`, `totp`, `pin`, `psk`, `pem`,
  `hmac`, `private` or `seed` (which covers `user_pw`, `auth_header`, `token_value` and the like);
- ends in `key` or `keys` (such as `key`, `api_key`, `x-api-key`, `tsig_key`, `apikeys`, `tsigkey`, `privkey`,
  `masterkey` and `s3key`), except `dnskey`, `cdnskey`, `monkey`, `donkey`, `turkey`, `jockey`, `hockey`,
  `whiskey`, `lackey`, `hotkey` and `turnkey`, with or without a final `s`;
- ends in `token`, `tokens`, `secret`, `secrets`, `cookie`, `cookies`, `bearer`, `authorization`, `csrf`, `xsrf`,
  `sessionid` or `credentials` (such as `accesstoken`);
- contains `password`, `passwd`, `passphrase`, `privatekey`, `secretkey` or `credential` (such as
  `userpassword`);
- or is `code` or `codes` after `recovery`, `invite`, `invitation`, `reset`, `verification`, `verify`,
  `confirmation`, `activation`, `otp`, `mfa`, `login`, `security`, `backup`, `access` or `pairing`, as a word of
  its own or in the same word (`recovery_code`, `otpcode`).

A name that only says something about a secret is not redacted: one whose first word is `has` or `is`
(`has_password`), or whose last word is `id`, `ids`, `tag`, `tags`, `name`, `names`, `count`, `changed`, `age`,
`days`, `file`, `files`, `algorithm`, `type`, `kind`, `size`, `bits`, `state`, `created`, `usage`, `method`,
`result`, `failed`, `ok`, `zone`, `expires`, `expiry`, `expired`, `scope`, `used`, `set`, `version`, `ip`, `ipv4`,
`ipv6` or `through` (such as `key_id`, `key_tag`, `tsig_key_name`, `password_age_days`, `key_file`,
`key_algorithm`, `auth_method`, `token_expires`, `token_last_used`, `password_set` and `private_ip`). Two
exceptions stay redacted: `session_id` and `session_ids`, since a session ID is the secret itself, and `set` after a
word that ends in `key` or `keys` (`key_set`), which may be a set of keys. Names such as `dnskey`, `keytag`,
`rcode`, `code`, `hash`, `signature`, `sig` and `mac` are not secret. This is a safety net: the server never logs
secrets on purpose.

A record is at most 64 KiB long and has at most 64 fields of its own. A longer one is cut: its last string value is
shortened, the fields after it are left out, and `"truncated":true` is added at the end, so the line is still valid
JSON. Destinations with a smaller limit, such as syslog over UDP, cut records the same way.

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
  files are deleted: first the oldest query and debug files, then, for a service or security record only, the
  oldest service files. Query and debug records never cause a service file to be deleted: when they do not fit,
  they are dropped and counted as failed, so that a flood of queries never deletes the security records.
- `log.file.max_age` (`7d`): a rotated file is deleted when its oldest record reaches this age.

The limits hold even when the server cannot rotate or delete files, such as in a read-only folder: it keeps writing
to the current file while the limits allow, tries to rotate again every second, and counts the records that do not
fit as failed. When the oldest record of the current file reaches `max_age` and the file still cannot be rotated,
the file is emptied, so that no record is kept longer than `max_age`; if it cannot be emptied either, its new
records count as failed. When a write fails, such as on a full disk, the records that were not written count as
failed, and a line cut in the middle is removed from the file.

A file is rotated when it reaches a tenth of `max_size`, or a seventh of `max_age` (one day, by default). The
rotated file is named after the time of its oldest record, in UTC, such as
`query-20261211T120000.000000000Z.log`. At start, files left by an earlier run are rotated and count towards
the limits.

A log file is never a symbolic link. The server opens the log files without following links (`O_NOFOLLOW`), so that
it never writes outside `log.file.dir`. The folder itself may be a link, if you choose to put the logs elsewhere:
`log.file.dir` pointing to a link to a folder works. A link with the name of a rotated file, such as
`service-20261211T120000.000000000Z.log`, counts with the size of the link itself and is deleted at the next
cleanup: the link is removed, never its target.

At start, the server checks that it can create files in `log.file.dir` and opens the file of each type sent to
`file`. If the folder cannot be created or written, or a file cannot be opened for appending (no permission, the
path is a folder, or the path is a symbolic link, to a file, to a folder or to nothing), the server does not start:
`serve` exits with code 1 and prints the path and the reason, and changes neither the link nor its target, such as:

```text
udns-server serve: cannot start the logs: log: the log folder /var/lib/udns-server/logs cannot be written: permission denied
udns-server serve: cannot start the logs: log: cannot open the log file /var/lib/udns-server/logs/service.log: is a symbolic link
```

A FIFO (named pipe) in place of a log file is accepted, for a program that reads the records as they come. If no
program reads it yet, the server starts anyway and treats the FIFO as a stuck destination: the records wait in the
queue of the destination, and those that do not fit are dropped and counted, until a reader comes.

To check the folder, the server creates and deletes an empty file named `.write-check-` followed by random
characters. If the server is killed in between, the file is left behind; the next start deletes those that are at
least a minute old. Only empty regular files are deleted: a file with that prefix that has content, such as
`.write-check-notes.txt`, a folder or a symbolic link is left alone.

A failure after the start, such as a disk that fills or a folder made read-only, does not stop the server: the
records are counted as failed (`udns_log_destination_failed_total`).

A symbolic link put in place of a log file by another program after the start does not stop the server either, and
its target never changes. While the file is open, the records keep going to the original file, which the server
still holds. At the next rotation, the link itself is renamed to the rotated name, counts with the size of the link
and is deleted at the next cleanup, and a new regular file is created for the next records. A record counts as
failed only when the server has to open the file again, such as after a failed write, and finds the link there.

A log file with another name, a hard link, is not refused. It is one file under two names: the server writes to it
as to any log file, so the records also appear under the other name, and renames and deletes only the name in
`log.file.dir`; at start, one that has records is rotated like any file left by an earlier run. Creating a hard link to a file requires being able to write to that
file (`fs.protected_hardlinks` on Linux), so it gives no access that its creator did not have, and tools that copy
or back up folders with hard links would otherwise keep the server from starting.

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
receiver is busy, loses only that record and does not count as a connection failure. An unreachable syslog server,
or a local syslog that is down, never stops the server from starting.

### Standard output

One JSON line per record. Under systemd or Docker, the journal or the Docker log driver keeps them. When a write
fails in the middle of a line, the cut line is ended before the next record, or at shutdown.

## Queues and dropped records

Records wait in memory before they are written:

| Queue | Records | Memory |
|---|---|---|
| general: service, query and debug records | 65,536 | 64 MiB |
| security, so that a flood of queries cannot push security records out | 4,096 | 4 MiB |
| per destination, general records, so that a slow destination does not delay the others | 8,192 | 8 MiB |
| per destination, security records | 4,096 | 4 MiB |

When a queue is full, in records or in memory, new records are dropped and counted, per queue and per destination.
A record is charged the memory it really holds, as the Go memory allocator hands it out, which is more than its
line: in the general and security queues, the record, its list of fields and the blocks of its message and string
values (a string shorter than 16 bytes may hold a block of 16), plus the length of the field names, which are
written in the code; in the queues of the destinations, the record and the block of its JSON line. A typical query
has a line of 290 bytes, charged 848 bytes in its entry queue and 384 in a destination; a failed login has a line of
250 bytes, charged 574 bytes in its entry queue and 320 in a destination.

The memory limit of each queue holds its whole capacity of typical records: a line of up to 450 bytes with up to 10
fields. Larger records fill the memory before the capacity, and the records past it are dropped and counted. Memory
charged per record, in bytes, and the records each queue takes, by the length of the line:

| Line | General queue, query (10 fields) | Security queue, 10 fields | Security queue, login (6 fields) | Destination, general and security parts |
|---|---|---|---|---|
| 450 bytes | 1,008: 65,536 | 995: 4,096 | 782: 4,096 | 544: 8,192 and 4,096 |
| 512 bytes | 1,072: 62,601 | 1,059: 3,960 | 846: 4,096 | 576: 8,192 and 4,096 |
| 600 bytes | 1,152: 58,254 | 1,139: 3,682 | 942: 4,096 | 704: 8,192 and 4,096 |
| 700 bytes | 1,280: 52,428 | 1,267: 3,310 | 1,038: 4,040 | 768: 8,192 and 4,096 |
| 800 bytes | 1,408: 47,662 | 1,363: 3,077 | 1,134: 3,698 | 960: 8,192 and 4,096 |
| 896 bytes | 1,472: 45,590 | 1,491: 2,813 | 1,262: 3,323 | 960: 8,192 and 4,096 |
| 1,024 bytes | 1,600: 41,943 | 1,619: 2,590 | 1,454: 2,884 | 1,088: 7,710 and 3,855 |

The longest line with which each queue still takes its whole capacity:

| Queue | Longest line |
|---|---|
| general queue, query (10 fields) | 475 bytes |
| security queue, 10 fields | 472 bytes |
| security queue, login (6 fields) | 685 bytes |
| destination, general part | 896 bytes |
| destination, security part | 896 bytes |

Whatever the records, with the four destinations stuck the queues hold at most 116 MiB: 64 + 4 + 4 × (8 + 4). A
record counts as written only once it reaches its destination; records lost because a destination failed, was
unreachable or reached its limits count as failed. A growing count means that a destination is too slow or
unreachable.

On shutdown, the server writes the records still waiting for up to 5 seconds. When that time runs out, every
record not yet written, in a queue, in a buffer or in a write that is still blocked, is counted as dropped before
the server reports the totals and exits, so that for each destination the records it received are written,
dropped or failed. The destinations are then closed without writing what they still hold.

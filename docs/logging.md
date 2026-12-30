# Logging

The server writes its logs as JSON, one record per line, and sends them to one or more destinations: files, the
local syslog, a remote syslog server and the standard output (plus binary DNSTAP for DNS query logs). Logging never
slows down DNS answers: when a destination is slow or unreachable, records are dropped and counted instead.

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
{"time":"2026-12-11T12:00:00.123456Z","level":"info","type":"service","msg":"started","server":"ns1","version":"0.18.0"}
```

Service and API request durations are numbers of milliseconds, in fields ending in `_ms`; DNS query and debug request
durations are integer microseconds, in `duration_us`. Field names are unique in a record: a field that
repeats one of the names above, or `truncated`, is written with a `_` prefix (`_msg`), and a field that repeats an
earlier one gets a numbered suffix (`user`, `user_2`, `user_3`). Invalid UTF-8 and the character U+FFFD are both
written as `\ufffd`, so two names that read the same are always told apart.

Values of fields that name a secret are always written as `[redacted]`. Redaction goes by the name of the field
only: a secret put in a field with an innocent name, such as `value`, `header`, `url` or `error`, is written as it
is. Whoever adds a record is responsible for never putting a secret in such a field.

Names are compared word by word, in any case: words are separated by any character that is not a letter or a digit,
in any script (a space, `_`, `-`, `.`, or an invisible character such as U+200B), and by a change of case, so
`Private-Key`, `private_key` and `privateKey` are the same two words. A name is read in three ways, and it is
redacted when any reading makes it a secret: a change of case after an acronym ends the acronym before its last
letter or after it (`APIKey` and `APIkey` are both `api` and `key`, and `SESSIONid` is `session` and `id`), and case
is also ignored altogether (`pASSWORD` is `password`). A lone `s` stays with the acronym (`IDs`, `keyIDs`). Digits at
the end of a word are ignored: `key1` is `key`. A word made of words of the lists below, without a separator, is
read as those words: `passhash` is `pass` and `hash`, `keypath` is `key` and `path`. When two splits have the fewest
words, the name is read with each (`tokensid` is `tokens` and `id`, or `token` and `sid`, and is redacted). A key
exception, with or without a final `s`, is read whole (`dnskeys`). A name with more than 128 letters and digits is
always redacted; one with 128 is read as any other. When in doubt, a name is redacted.

A name is secret when one of its words is a secret word (`user_pw`, `auth_header`, `token_value`); ends in `key` or
`keys` (`api_key`, `x-api-key`, `tsigkey`, `privkey`, `masterkey`, `apikeys`), except the key exceptions, with or
without a final `s`; is a word that cannot be split and ends in a secret ending (`accesstoken`, `eabhmac`) or
contains a secret part (`userpassword`); or is `code` or `codes` after a code word, as a word of its own or in the
same word (`recovery_code`, `otpcode`).

A name that only says something about a secret is not redacted:

- a flag: its first word is a flag word (`has_password`), unless its last word is a value word (`has_secret_value`
  and `is_token` are redacted);
- a fact: its last word is a fact word (`key_id`, `tsig_key_name`, `key_file`, `auth_method`, `token_expires`,
  `private_ip`); a key fact word after a word that ends in `key` or `keys` (`key_state`); or the second word of a
  fact pair (`password_set`, `token_last_used`), while the same last word after other words may hold the secret
  (`token_set`, `password_used` and `session_state` are redacted);
- a visible name: the whole name is one of the visible names below, in any form (`key_path`, `keyPath`, `KEY_PATH`,
  `keypath`). A word before or after it makes another name, which is redacted when it has a secret word:
  `key_hash` is visible, but `api_key_hash`, `master_key_path`, `UDNS_KEY_PATH`, `s3_keys` and `key_hash_value` are
  redacted.

Three exceptions stay redacted: `session_id` and `session_ids`, since a session ID is the secret itself, and `set`
after a word that ends in `key` or `keys` (`key_set`), which may be a set of keys. `s3_key` is not redacted, but
`s3key`, glued, is. Names such as `dnskey`, `keytag`, `rcode`, `code`, `hash`, `signature`, `sig`, `mac`,
`tsig_mac`, `nsec3_salt`, `ds_digest` and `nonce` are not secret. This is a safety net: the server never logs
secrets on purpose.

The lists, as the server uses them:

- secret words: `password`, `passwords`, `passwd`, `passphrase`, `passcode`, `pwd`, `pw`, `pass`, `secret`,
  `secrets`, `token`, `tokens`, `authorization`, `auth`, `bearer`, `cookie`, `cookies`, `session`, `sessions`,
  `sessionid`, `sid`, `csrf`, `xsrf`, `credential`, `credentials`, `cred`, `creds`, `jwt`, `otp`, `totp`, `pin`,
  `psk`, `pem`, `hmac`, `private`, `seed`, `proof`, `proofs`
- secret endings: `token`, `tokens`, `secret`, `secrets`, `cookie`, `cookies`, `bearer`, `authorization`, `csrf`,
  `xsrf`, `sessionid`, `credentials`, `hmac`, `proof`, `proofs`
- secret parts: `password`, `passwd`, `passphrase`, `privatekey`, `secretkey`, `credential`
- key exceptions: `dnskey`, `cdnskey`, `monkey`, `donkey`, `turkey`, `jockey`, `hockey`, `whiskey`, `lackey`,
  `hotkey`, `turnkey`
- code words: `recovery`, `invite`, `invitation`, `reset`, `verification`, `verify`, `confirmation`, `activation`,
  `otp`, `mfa`, `login`, `security`, `backup`, `access`, `pairing`
- flag words: `has`, `is`
- value words: `value`, `values`, `data`, `hash`, `hashes`, `bytes`, `material`, `pem`, `prefix`, `pair`, `hex`,
  `b64`, `base64`, `plain`, `raw`, `token`, `tokens`
- fact words: `id`, `ids`, `tag`, `tags`, `name`, `names`, `count`, `changed`, `age`, `days`, `file`, `files`,
  `algorithm`, `type`, `kind`, `size`, `bits`, `created`, `usage`, `method`, `failed`, `ok`, `zone`, `expires`,
  `expiry`, `expired`, `scope`, `version`, `ip`, `ipv4`, `ipv6`, `through`
- key fact words: `state`
- fact pairs: `password set`, `passwords set`, `passwd set`, `passphrase set`, `last used`, `auth result`
- visible names: `key path`, `key dir`, `key length`, `key len`, `key alg`, `key algo`, `key ttl`, `key flags`,
  `key status`, `key role`, `key error`, `key fingerprint`, `key digest`, `key hash`, `public key`, `pub key`,
  `public key pem`, `dns key`, `config key`, `unknown key`, `duplicate key`, `missing key`, `object key`, `s3 key`,
  `backup object key`, `cache key`, `rate limit key`, `token zones`, `token role`, `token owner`, `token user`,
  `auth user`, `auth scheme`, `session user`, `tokens left`, `token bucket`, `secret rotated`, `secret rotation`,
  `session timeout`, `session ttl`, `session start`, `session max`, `session idle`, `sessions active`,
  `active sessions`, `password policy`, `password length`, `password min length`, `password attempts`,
  `recovery codes left`, `cookie domain`, `cookie path`, `private network`, `private address`, `private addr`
- words that only help to split glued names: `admin`, `rate`, `key`, `keys`, `code`, `codes`, `last`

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

### Requests of the API

Each request has a service record, `API request`, with `client` (the address), `route` (the one of the contract, and not
the path that came), `status`, `duration_ms` and, when there is one, `account`, `zone` and the `code` of the error. A body,
a password, a session, a token or a cookie is never in it. The status, which each page asks for by itself, has the level
`debug`, and an error of the server has `error`. Of the requests of one client refused in a row for being too many, only the
first has a record.

Logins, changes of passwords, accounts, permissions and tokens have a security record too, with `client` and, in `by`, the
account. A refused login has the name that was typed only when that account exists: a password typed in the place of the
name does not get into the log.

When debug mode is enabled, API request and response records include sanitized headers and bodies (up to 16 KiB after
redaction, cut on a UTF-8 boundary with `...[truncated]`). Sensitive routes (`/session`, `/me`, `/me/password`,
`/users`, `/users/{user}`, `/tokens`, `/tokens/{token}`, `/tools/tlsa-from-pem`, `/zones/{zone}/tsig-keys`,
`/zones/{zone}/tsig-keys/{key}`, `/zones/{zone}/dnssec`, `/zones/{zone}/dnssec/{action}`, and unmatched routes) always
log `[redacted]` as their body so secrets, PEM payloads, and account email addresses never appear in `debug.log`.
For other routes, JSON bodies are recursively redacted by key name before truncation, and malformed or plain-text bodies
also redact JSON-style secret key-value pairs, `Bearer`/`Basic` credentials, `udns_` tokens, and complete or truncated
PEM private keys.

## Destinations

Each of `log.service`, `log.query` and `log.debug` takes a list of destinations: `file`, `syslog`,
`syslog-remote` and `stdout`; `log.query` additionally accepts `dnstap` (binary Frame Streams / Protobuf). An empty
list turns that type off, except that `log.service: []` still writes `security` events to `stdout`.

### Files

Files are written in `log.file.dir` (`logs/` in the data folder), one per type: `service.log` (with the security
records), `query.log` and `debug.log`. They are readable only by the service user (permission 0600), because query
logs hold the IP addresses of clients.

The server rotates and deletes the files by itself, within two limits that apply to all log files together:

- `log.file.max_size` (`1GB`): the files never use more than this. When a new record would pass the limit, rotated
  files are deleted: first the oldest query and debug files, then, for a service or security record only, the
  oldest service files. Query and debug records never cause a service file to be deleted: when they do not fit,
  they are dropped and counted as failed, so that a flood of queries never deletes the security records. Packet-triggered
  `service` events — including DNS RRL `block`/`unblock` state-transition logs (capped globally at a burst of 16 and
  2/s per limiter, reporting suppressed transitions in `not_logged`) — are rate-limited for the same reason, so spoofed
  UDP floods cannot fill `service.log` or standard output and rotate away `security` records.
- `log.file.max_age` (`7d`): a rotated file is deleted when its oldest record reaches this age.

A rotated file that cannot be deleted, such as a folder with content put in its place, does not keep the others
from being deleted: it is skipped, still counts towards `max_size`, its error is reported, and the server tries to
delete it again a second later at the earliest. The server never deletes a folder with content.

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
`serve` exits with code 1 and prints the key, the path and the reason, and changes neither the link nor its target, such as:

```text
udns-server serve: cannot start the logs: log.file.dir: the log folder /data/logs cannot be written: permission denied
udns-server serve: cannot start the logs: log.file.dir: cannot open the log file /data/logs/service.log: is a symbolic link
```

A FIFO (named pipe) in place of a log file is accepted, for a program that reads the records as they come. If no
program reads it yet, the server starts anyway and treats the FIFO as a stuck destination: the records wait in the
queue of the destination, and those that do not fit are dropped and counted, until a reader comes.

To check the folder, the server creates and deletes an empty file named `.write-check-` followed by random
characters. If the server is killed in between, the file is left behind; the next start deletes those that are at
least a minute old. Only empty regular files are deleted: a file with that prefix that has content, such as
`.write-check-notes.txt`, a folder, a symbolic link, a FIFO or a socket is left alone.

A failure after the start, such as a disk that fills or a folder made read-only, does not stop the server: the
records are counted as failed (`udns_log_destination_failed_total`).

A symbolic link put in place of a log file by another program after the start does not stop the server either, and
its target never changes. While the file is open, the records keep going to the original file, which the server
still holds. At the next rotation, the link itself is renamed to the rotated name, counts with the size of the link
and is deleted at the next cleanup, and a new regular file is created for the next records. A record counts as
failed only when the server has to open the file again, such as after a failed write, and finds the link there.

A log file with another name, a hard link, is not refused. It is one file under two names: the server writes to it
as to any log file, so the records also appear under the other name, and renames and deletes only the name in
`log.file.dir`; at start, one that has records is rotated like any file left by an earlier run. Creating a hard link
to a file requires being able to write to that file (`fs.protected_hardlinks` on Linux), so it gives no access that
its creator did not have, and tools that copy or back up folders with hard links would otherwise keep the server
from starting.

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

### DNSTAP

`dnstap` is a query-log-only destination (`log.query`) that exports binary DNSTAP `AUTH_QUERY` and `AUTH_RESPONSE`
frames using a pure-Go Frame Streams (`fstrm`, content type `protobuf:dnstap.Dnstap`) and Protobuf wire encoder with
zero external dependencies.

`log.dnstap.address` sets the collector endpoint, with one of three transports:

| Address | Transport | Options |
|---|---|---|
| `unix:///path/to/dnstap.sock` | local Unix stream socket | absolute path |
| `tcp://host:port` | TCP Frame Streams | explicit host and port |
| `tls://host:port` | TLS 1.2+ Frame Streams | optional `log.dnstap.tls_ca_file` (custom CA) and `log.dnstap.tls_cert_file` / `log.dnstap.tls_key_file` (mTLS) |

Each event encodes both `AUTH_QUERY` (when a wire query is present) and `AUTH_RESPONSE`, including `identity`
(`log.dnstap.identity`, defaulting to `server.name`), `version`, socket family (`INET`/`INET6`), socket protocol
(`UDP`, `TCP`, `DoT`, `DoH`, `DoQ`), client IP/port, nanosecond timestamps and raw DNS wire payloads. DNSTAP obeys the
same on-demand query-log switches as `query.log` (off by default, capped at 72 hours globally, or opt-in per zone).

The server performs the bidirectional Frame Streams handshake (`CONTROL_READY`, `CONTROL_ACCEPT`, `CONTROL_START`) on
first send and reconnects with exponential backoff from 1 to 30 seconds on disconnect. Events flow through a dedicated
non-blocking output queue (`8,192` events / `8 MiB`); drops and collector errors are counted in
`udns_log_destination_dropped_total{destination="dnstap"}` and `udns_log_destination_failed_total{destination="dnstap"}`
without delaying DNS answers. On shutdown, `CONTROL_STOP` is sent within the 5-second flush window.

## Queues and dropped records

Records wait in memory before they are written:

| Queue | Records | Memory |
|---|---|---|
| general: service, query and debug records | 65,536 | 64 MiB |
| security, so that a flood of queries cannot push security records out | 4,096 | 4 MiB |
| per destination, general records, so that a slow destination does not delay the others | 8,192 | 8 MiB |
| per destination, security records | 4,096 | 4 MiB |

When a queue is full, in records or in memory, new records are dropped and counted, per queue and per destination.
A record is charged the memory it really holds, as the Go memory allocator hands it out, which is more than its line.
In the general and security queues, that is the record, its list of fields and one block with copies of its message
and of the names and texts of its fields (a block shorter than 16 bytes may hold a block of 16). The record keeps
nothing of the code that logs it: a name taken from a DNS packet, for example, is copied, and the packet is not kept
with it. When the texts of a record pass 65,556 bytes (the 64 KiB of the line, plus a margin of 20 for the text cut at
its end), only what its line can show is copied: no text past the 64 KiB of the line, and no value of a field whose
name is a secret, which never takes room from the fields after it. Every name is checked before its value is copied,
from the first record with it, whatever its length (a name of more than 128 letters and digits is a secret). Once a
record with a name of up to 128 bytes is written, the result for that name is remembered, and checking it again costs
almost nothing; up to 4,096 names are remembered, in at most about 1 MiB for each of the general and security queues.
A name not yet remembered, or longer than 128 bytes, is read again in each such record, by the code that logs it:
about 1 µs for a short name, and up to about 150 µs for a name of 128 letters, so up to about 10 ms for a record of
64 such names. Names written in the code, of up to 128 bytes, keep that cost away. A record is never charged more
than the memory limit of its queue, and never holds more than it is charged: a record larger than the whole limit is
dropped and counted. In the queues of the destinations, the record is charged its structure and the block of its JSON
line.

The memory limit of each queue holds its whole capacity of typical records: a query or a failed login with the
fields below, a client address written in full IPv6 (39 characters), a zone of 30 characters and a queried name of
up to 100 characters. Larger records fill the memory before the capacity, and the records past it are dropped and
counted. A query has the fields `client`, `port`, `transport`, `zone`, `name`, `qtype`, `rcode`, `size`,
`duration_us`, `view`, and conditionally `ecs` (privacy-truncated EDNS Client Subnet prefix when ECS is enabled on the
zone and the query carried a non-zero ECS option); a failed login has `user`, `client`, `port`, `method`, `reason` and
`path`. Memory charged
per record and the records each queue takes, with the server name `ns1`:

| Record | Line | Entry queue: charged, records taken | Destination: charged, records taken |
|---|---|---|---|
| query, name of 64 characters | 373 bytes | 880 bytes: 65,536 of 65,536 | 448 bytes: 8,192 of 8,192 |
| query, name of 100 characters | 409 bytes | 912 bytes: 65,536 of 65,536 | 480 bytes: 8,192 of 8,192 |
| query, name of 150 characters | 459 bytes | 976 bytes: 65,536 of 65,536 | 544 bytes: 8,192 of 8,192 |
| query, name of 253 characters | 562 bytes | 1,072 bytes: 62,601 of 65,536 | 640 bytes: 8,192 of 8,192 |
| failed login | 267 bytes | 576 bytes: 4,096 of 4,096 | 352 bytes: 4,096 of 4,096 |

Queries go through the general queue and the general part of each destination; logins, through the security queue
and the security part. With these fields, the general queue takes its whole capacity of queries with names of up to
201 characters.

Whatever the records, with the four JSON destinations stuck the queues hold at most 116 MiB: 64 + 4 + 4 × (8 + 4)
(adding the optional `dnstap` query destination adds one 8 MiB query output queue, for at most 124 MiB). A
record counts as written only once it reaches its destination; records lost because a destination failed, was
unreachable or reached its limits count as failed. A growing count means that a destination is too slow or
unreachable.

On shutdown, the server writes the records still waiting for up to 5 seconds. When that time runs out, every
record not yet written, in a queue, in a buffer or in a write that is still blocked, is counted as dropped before
the server reports the totals and exits, so that for each destination the records it received are written,
dropped or failed. The destinations are then closed without writing what they still hold.

# Command line

The `udns-server` binary holds the server and its command line tools.

```text
udns-server <command> [options]
```

Every command prints text by default, or JSON with `--json` where supported. Exit codes:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | failure |
| 2 | incorrect usage, such as an unknown command or option |

Run `udns-server help` for the list of commands, and `udns-server <command> -h` for the options of one.

| Command | What it does |
|---|---|
| `serve` | starts the server |
| `status` | shows local server, sync, GeoIP, certificate, backup, query-log and debug status |
| `admin reset-password` | gives an account a temporary password |
| `backup create\|list\|verify\|restore` | creates, lists, verifies and restores encrypted backups |
| `completion <bash\|zsh>` | generates a Bash or Zsh shell completion script |
| `config check` | validates the configuration and shows it, without secrets |
| `debug on\|off` | enables or disables temporary DNS and API debug logging |
| `group secret` | generates a new group secret |
| `healthcheck` | exits with 0 if the running server is ready |
| `licenses` | shows third-party licenses and notices |
| `query-log on\|off` | enables or disables DNS query logging globally or per zone |
| `server remove` | removes a server from the synchronization group |
| `version` | shows version, commit and platform |
| `zone import\|export\|check\|mem\|resync\|notify\|generate` | imports, exports, validates offline, estimates memory, resyncs, notifies zones or manages dynamic `$GENERATE` rules |

Options accept one or two dashes: `--json` and `-json` are the same. Commands that read the configuration take
`--config <file>`; without it, the file is `UDNS_CONFIG`, then `/etc/udns/server/config.yaml` (`/data/config.yaml` in
the Docker image). See [Configuration](configuration.md).

The path of the configuration file must not hold a control character (tab and line breaks included), a line or
paragraph separator, a mark that changes the direction of the text, an invisible character (a code point ignorable by
default, as listed in [Configuration](configuration.md)), or bytes that are not UTF-8 text: shown in a message or in the source of a key, it
could forge a line of the output or look like another path. Such a path is refused without being shown.
In `--config` it is incorrect usage, with exit code 2; in `UDNS_CONFIG` it makes the configuration invalid, with exit
code 1:

```console
$ udns-server config check
invalid configuration: UDNS_CONFIG: the path of the configuration file holds a control character, a line break, an invisible character or a mark that changes the direction of the text, or is not UTF-8 text; it is not shown
```

`UDNS_CONFIG` is not read, nor checked, when `--config` is given.

## serve

```text
udns-server serve [--config <file>]
```

Starts the server in the foreground, in this order:

1. reads and validates the configuration, and starts the logs;
2. opens the metrics and health endpoint on `metrics.listen`: from here on, `/readyz` answers `not ready`;
3. opens the [database](storage.md) in `data_dir`, and reads the zones into memory;
4. reads the [accounts](accounts.md) and, with `sync.new_group`, creates the first administrator when there is none.
   A warning in the log says when `admin.username` and `admin.password` are still set and of no use any more;
5. initializes [synchronization](sync.md) on `sync.listen` when `sync.group_secret` is set;
6. signs the zones that have [DNSSEC](dnssec.md), so that the first answer has its signatures. With large zones this takes a
   while: until the end, `/readyz` still answers `not ready`, and the DNS port is closed. A zone that takes long is
   [signed apart](dns.md#while-a-zone-is-not-signed-as-it-should-be), after the start;
7. begins accepting and dialing peers on the synchronization service;
8. starts the daily [retention](logs.md#daily-retention-purge) scheduler and the automatic [backup](backup.md) scheduler;
9. starts the optional [GeoIP](views.md#geoip-database-mmdb) watcher (`geoip.file`), loading the MMDB file in the background without blocking startup if it is missing or invalid;
10. prepares the shared server TLS certificate from PEM files (`https.cert_file`/`key_file`, with automatic file watch reload) or ACME (`https.acme.enabled` with `accept_terms: true`, using HTTP-01 on `http.listen` and/or TLS-ALPN-01 on `https.listen`) whenever `https.listen`, `dot.listen` or `doq.listen` is configured;
11. opens the [DNS service](dns.md) on `dns.listen` (UDP and TCP), `dot.listen` ([DoT](dot-doh.md), RFC 7858, TCP) and `doq.listen` ([DoQ](dot-doh.md), RFC 9250, UDP), restoring any persisted query-log or debug switch deadlines;
12. opens the [web interface](web-interface.md#opening-it) (`/`), the [HTTP API](api.md) (`/api/v1`), the [MCP server](mcp.md) (`/mcp`) and, when `doh.enabled` is true, [DoH](dot-doh.md) (`/dns-query`, RFC 8484) on `http.listen`, `http.unix_socket` and, with a certificate or ACME, on `https.listen` (TCP, plus UDP/QUIC when `doh.http3` is true);
13. opens the local administration socket `udns.sock` (`0600`) in `data_dir` for CLI commands (`status`, `healthcheck`, `admin reset-password`, `server remove`, `query-log`, `debug`, `backup create`, `backup restore --zone`, `zone import`, `zone export`, `zone mem`, `zone resync`, `zone notify`, `zone generate`; `healthcheck` queries `udns.sock` first and falls back to `/readyz` on `metrics.listen`) and runs a 60-second background sweep that removes expired RRsets (`expires_at`) via synchronized batches;
14. is ready, logs a `started` record, and sends `READY=1` over `NOTIFY_SOCKET` (`sd_notify`) when running under systemd `Type=notify`. A server that waits for its first copy logs `started` too, and is not ready until the first copy finishes: see below.

A server without data does not know where they come from, and does not start without one of these:

- `sync.new_group: true`, in the first server of a new group, with `admin.username` and `admin.password`. With data
  in the folder, it is not needed any more;
- `sync.peers`, in the others, with `sync.group_secret`. Until the first copy of the data is complete, such
  a server is not ready: DNS queries get `SERVFAIL`, `/readyz` answers 503, `healthcheck` fails, with exit code 1, and nobody can
  sign in. Once the first copy finishes, the server logs `the first copy of the data of the group is complete` and becomes ready; see [Synchronization](sync.md).

An empty `metrics.listen`, `dns.listen`, `dot.listen`, `doq.listen`, `http.listen`, `http.unix_socket`, `https.listen` or `sync.listen` leaves that listener off (synchronization also stays off without `sync.group_secret`). The fields of `started` say what is running:

| Field | Content |
|---|---|
| `version`, `commit` | the binary |
| `config` | the configuration file read, or empty |
| `defaults` | the set of [defaults](configuration.md) that applies: `host`, or `image` in the Docker image |
| `dns` | the addresses of the UDP/TCP DNS service, separated by commas; empty when it is off |
| `dot` | the addresses of the DNS-over-TLS (`dot.listen`) service, separated by commas; empty when it is off |
| `doq` | the addresses of the DNS-over-QUIC (`doq.listen`) service, separated by commas; empty when it is off |
| `doh` | `true` when DNS over HTTPS (`doh.enabled`) is active on `/dns-query`, `false` otherwise |
| `doh_http3` | `true` when DoH over HTTP/3 (`doh.http3` with `doh.enabled` and HTTPS active) is running, `false` otherwise |
| `http`, `https` | the address of each one; empty when it is off |
| `sync` | the address of the synchronization service; empty when it is off |
| `metrics` | the address of the metrics endpoint; empty when it is off |
| `memory_limit_bytes` | the [limit of memory](accounts.md#cost-of-a-password) of Go, or 0 without one |
| `pid` | the process |

An invalid configuration, a log destination that cannot be opened, an address already in use, a database that is
damaged or in use by another process, or a master key that is missing or is not the one of the database stops the
server at once, with exit code 1 and a message on the standard error. What had already started is closed. An unknown
option or an extra argument stops it with exit code 2 and the usage. The message, and the `error` record with the same
text, name the key to look at, never its value. The one of the [logs](logging.md#files) has the path too, which says what to
correct, and only goes to the standard error, since there are no logs yet:

```text
udns-server serve: cannot start the logs: log.file.dir: the log folder /data/logs cannot be written: permission denied
udns-server serve: cannot start the DNS service: dns.listen: listen udp4: bind: address already in use
udns-server serve: cannot open the database: data_dir: the master key is missing: udns.db has data and master.key is not there; restore the key file that goes with this database. No data was changed
```

A failure of the start is one even when `SIGTERM` or `SIGINT` arrived while
the server was starting: the exit code, the message and, once the logs are up, the `error` record are the same. That
message is the only report of a failed start, so the server waits up to 5 seconds for a slow standard error to take
it, such as a journal that catches up or a pipe reader that comes back late. `SIGTERM` or `SIGINT` cuts that wait
short, even when it arrived earlier in the start: the message is still written to a standard error that takes it, and
one that is stuck gets at most 0.5 seconds more. `SIGHUP` changes nothing, and does not end the process. When the
logs had already started, as with a metrics address in use, the records still queued are written during that same
wait, for up to 5 seconds, and the records lost are then reported as on shutdown, waiting at most 0.5 seconds more.
With the standard output and the standard error both stuck, a failed start ends in about 5 seconds, or about
5.7 seconds when the logs had started (measured: 5.0 and 5.7 seconds).

Configuration warnings, such as a missing `backup.key`, and what the database finds when it opens, such as a file that
other users could read, are logged as `warn` records and do not stop the server.

While the server runs, a failure of one service does not stop the others: if the metrics endpoint stops by itself, the
log has an `error` record, `the metrics endpoint stopped`, and DNS queries go on being answered. The record of the HTTP and
HTTPS services is `a service stopped; restart the server to have it back`. The same is so when the
disk fails and the database stops taking changes: see [Storage](storage.md#durability).

| Signal | Effect |
|---|---|
| `SIGTERM`, `SIGINT` | stops the server, within 10 seconds |
| `SIGHUP` | reads the configuration again and applies the 11 reloadable keys: `dns.proxy_protocol`, `dns.firewall`, `dns.confine_to_zone`, `dns.report_channel`, `geoip.file`, `http.trusted_proxies`, `https.cert_file`, `https.key_file`, `sync.group_secret`, `sync.group_secret_previous` and `log.level` |

Subscribing to these signals is the first step of `serve`. Before it, in the first moments after the process starts,
a signal still has its default effect: `SIGHUP`, like `SIGTERM` and `SIGINT`, ends the process at once, killed by the
signal. How long that window lasts depends on the machine and on its load, and no length is guaranteed. A service
manager that sends `SIGHUP` right after starting the process can lose it that way; wait until the `started` record,
or until `healthcheck` passes, before reloading. From the subscription on, `SIGHUP` never ends the process, and
`SIGTERM` or `SIGINT` ends `serve` in every case, within 10 seconds, its help (`serve -h`) and a usage error included,
even when the standard output or the standard error is a pipe that nobody reads. The signals stay captured until the
process ends: a second `SIGTERM` or `SIGINT`, or a `SIGHUP`, after the first one changes neither the shutdown nor its
exit code. The other commands do not capture signals, which keep their default effect there.

A `SIGHUP` that reaches the server after `SIGTERM` or `SIGINT` does not reload the configuration. The server looks for
a shutdown request each time it takes a `SIGHUP`, and again once it has read the configuration, before it applies
it: a request found then stops the server, and a reading already made is dropped, neither applied nor logged. The
system may hand over two signals sent at the same moment in either order, and `SIGHUP` is often handed over first. A
reading that starts that way still runs to its end before the shutdown begins, for as long as the reading takes,
which depends on the size of the file and on the load of the machine: about half a second or more for a configuration
file of 800 KB on a busy machine. The one case left is a `SIGHUP` sent after `SIGTERM` or `SIGINT` that reaches the
server first, when the system hands the shutdown request over only after the server has finished reading the
configuration: that reload is applied and logged before `stopping`, as for a `SIGHUP` sent earlier. With `SIGHUP`
sent right after `SIGTERM` or `SIGINT` on a busy machine, this happens in a few runs in a hundred, on macOS and on
Linux, even with a small configuration file, whose reading is short. In every case the exit code is 0, the shutdown
keeps its limits, and there is no reload after `stopping`.

`SIGTERM` or `SIGINT` that arrives while the server is still starting ends every wait of the start, such as the
reading of the zones, or the lookup of a host name in `metrics.listen` on a DNS server that does not answer: the server does not log `started`,
logs `stopping` and `stopped` once its logs are up, and ends with exit code 0, as a shutdown requested while running,
within the same limits. Exit code 0 means that the start was interrupted by the request, or had not failed; a start
that failed for a reason of its own, such as a metrics address already in use, ends with exit code 1, as above.
`SIGHUP` that arrives during the start is applied once the server is up. Several `SIGHUP` received while a reload is
still running make a single new reload after it, and never delay a `SIGTERM` or `SIGINT`: a shutdown request is
handled as soon as the reading of the configuration under way ends, and that reading is dropped.

On `SIGTERM` or `SIGINT`, the server:

1. logs `stopping` and reports itself not ready;
2. stops receiving in every service at the same time, and finishes the answers in progress, for up to 2 seconds. Over
   TCP, it waits in that time for the clients to take their answers. A service that needs longer is closed as it is,
   and the log has a `warn` record;
3. closes the database, for up to 1 second. If the disk takes longer, the process ends without it, the log has a `warn`
   record, and nothing confirmed is lost: the next start recovers the database, as after a crash;
4. logs `stopped`, and writes the log records still queued for up to 5 seconds.

A log destination that is stuck, such as a
standard output that nobody reads, cannot delay the shutdown past that limit: its remaining records are dropped and
counted. Shutdown ends with exit code 0.

When any log record was lost since the start, the server reports it on the standard error as it ends, after a first
line when the 5 seconds ran out. Each line counts one kind of loss in one place, and counts are never added up. With
the standard output and `service.log` stuck and a remote syslog server that refuses the connection:

```text
udns-server serve: the logs were not fully written within 5s (context deadline exceeded)
udns-server serve: log records lost: destination file: 5 dropped, 0 failed
udns-server serve: log records lost: destination syslog-remote: 0 dropped, 5 failed
udns-server serve: log records lost: destination stdout: 5 dropped, 0 failed
```

When an entry queue was full at some point, a line such as `udns-server serve: log records lost: queue general: 12
not queued` comes before the destinations.

| Line | Counts | Metric |
|---|---|---|
| `queue <queue>: N not queued` | records that never got into the entry queue `general` (service, query and debug records) or `security`, because it was full, in records or in memory; they reached no destination | `udns_log_queue_dropped_total` |
| `destination <name>: N dropped, M failed` | for one destination (`stdout`, `file`, `syslog`, `syslog-remote`, `dnstap`): records dropped because its queue was full or the 5 seconds ran out, and records lost because it returned an error or was unavailable | `udns_log_destination_dropped_total`, `udns_log_destination_failed_total` |

A record sent to several destinations is counted by each destination that lost it, so in the example above 5
records were lost in 3 destinations. Only queues and destinations with losses are listed, and nothing is written when
no record was lost.

Messages on the standard error during the shutdown are best effort. When the standard error is stuck too, as with
`serve 2>&1 | ...` and a reader that stops reading, the server waits at most 0.5 seconds for its message and ends
without it: the shutdown still ends in about 5.7 seconds (5 for the logs, 0.2 for the destinations that stay blocked
to give up, and 0.5 for the message), with exit code 0. A DNS answer or a request to the metrics endpoint still in
progress at that moment adds up to 2 seconds, and a disk that does not answer 1 more, for about 8.7 seconds in all. If
the shutdown ever took longer than 9.5 seconds, also when it was requested during the start, the process would end at
once with exit code 1, waiting at most 0.25 seconds for its message, so always within 10 seconds.

The server ignores `SIGPIPE`. When the reader of its standard output or standard error goes away, such as
`serve | head -1`, the writes fail, the records sent to that output are lost, counted in
`udns_log_destination_failed_total` and reported as the server ends, and the server keeps running; `SIGTERM` still
ends it with exit code 0. Keep a second log destination, such as `file`, when the standard output may go away.

On `SIGHUP`, the server applies the new log level and logs `configuration reloaded`, an `info` record with the new
log level in the field `log_level`. The record is written when the level before the reload or the new one lets `info`
through: before the new level applies when the old one does, such as from `info` to `error`, and after it when only
the new one does, such as from `error` to `debug`. When both levels are `warn` or `error`, a reload applied leaves no
record, as any other `info` event: the level is your filter. The server logs `configuration not reloaded; keeping the
current one`, an `error` record, when it cannot apply the configuration, so with the level at `warn` or `error` the
absence of that record after a `SIGHUP` confirms the reload. The other keys need a restart; the server logs which
ones changed, under the new level, in a `warn` record,
`configuration changes need a restart to take effect`, by name only, as a comma-separated list in the field `settings`.
A key changes when its value changes, or when it comes from somewhere else, such as a variable instead of the file; a
key that only moved in the file, such as after a comment added on top, has not changed. A secret whose value changed, such as a new password in the file of `admin.password_file`, is listed by its key,
`admin.password`, never with its value. In total, `SIGHUP` reloads **11 keys** without restarting: `dns.proxy_protocol`,
`dns.firewall`, `dns.confine_to_zone`, `dns.report_channel`, `geoip.file`, `http.trusted_proxies`, `https.cert_file`,
`https.key_file`, `sync.group_secret`, `sync.group_secret_previous` and `log.level`. `dns.proxy_protocol`,
`dns.firewall`, `dns.confine_to_zone` and `dns.report_channel` apply immediately to live DNS handling;
`http.trusted_proxies`, `https.cert_file` and `https.key_file` apply at once too, and the certificate is read again
even when the keys are the same: the log has `the certificate of HTTPS changed`, or the reason why the one in use goes on.
New HTTPS, DoT and DoQ connections immediately receive the updated certificate while open sessions stay alive. Turning
HTTPS, DoT (`dot.listen`), DoQ (`doq.listen`), DoH (`doh.enabled`, `doh.http3`) or `http.unix_socket` on or off, or
changing their listen addresses, needs a restart. `geoip.file` also applies at once: keeping the same path forces an
immediate reload (preserving the previous valid database on error), and changing the path swaps in a new watcher
cleanly without interrupting queries. `sync.group_secret` and `sync.group_secret_previous` apply at once too when
synchronization is running, logging a `security` record `sync group secrets reloaded` (with `has_previous`, never any
secret value), or an `error` record if the current secrets are kept; enabling or disabling synchronization needs a
restart. If the configuration has become invalid, the server logs why and keeps the one it is running with.

## admin reset-password

```text
udns-server admin reset-password [--config <file>] [--json] <account>
```

Gives an account a temporary password, for who lost the one of an administrator. The password has to be changed at the
first access, and the sessions of the account end. Its tokens, its role and whether it is active stay as they are.

```console
$ udns-server admin reset-password alice
Temporary password of alice: XXXXX-XXXXX-XXXXX-XXXXX
It has to be changed at the first access. The sessions of the account have ended.
```

Run it in the machine of any server of the group, **as the user of the server**: `sudo -u udns udns-server ...`, or
`docker exec udns udns-server ...`. The change goes to the other servers, and the history has it, as made by the command
line.

- **With the server running**, the command asks the server, over the Unix socket `udns.sock` in the data folder, which only
  the user of the server and the superuser may open. The log has a `security` record, without the password.
- **With the server stopped**, the command opens the database itself. It refuses to run as another user, whose files the
  server could not open later.

The path of a Unix socket has a limit, of 107 bytes in Linux. In a data folder with a longer one, the server logs a warning
when it starts, and the command works only with the server stopped.

With `--json`, the output is one line with the fields `user`, `password`, `active`, `administrator` and `error` (empty when
the password was changed):

```json
{"user":"alice","password":"XXXXX-XXXXX-XXXXX-XXXXX","active":true,"administrator":true,"error":""}
```

## config check

```text
udns-server config check [--config <file>] [--json]
```

Validates the configuration and shows every key with its value and where the value came from: `default`,
`file <file:line:column>`, with the line and column of the key, or `env <variable>`. Secrets are always shown as
`[redacted]`, and an empty value as `""`. Warnings follow the table. The columns are aligned on the widest value of
up to 80 characters: a longer value, such as a long list of addresses, is written whole on its line, with its source
after it, and leaves the other lines as they are. `Defaults` says which set of defaults applies: `host installation`, or
`Docker image` when the file `/.udns-server-image` exists.

```console
$ udns-server config check --config /etc/udns/server/config.yaml
Configuration file: /etc/udns/server/config.yaml
Defaults: host installation

KEY                         VALUE                      SOURCE
server.name                 ns1.example.net            file /etc/udns/server/config.yaml:3:3
data_dir                    /var/lib/udns/server       default
...
sync.group_secret           [redacted]                 env UDNS_SYNC_GROUP_SECRET
...

Warnings:
  backup.key is not set: there are no automatic backups

The configuration is valid.
```

Exit code 0 means valid, with or without warnings. An invalid configuration prints every problem on the standard
error, with where it was found and why, and exits with 1. A message names the key and where it was found, never the
value read, nor the name of an unknown key, which could hold a secret written in the wrong place:

```console
$ udns-server config check
invalid configuration: /etc/udns/server/config.yaml:12:3: sync: unknown key in this section; see the list of keys in the configuration documentation
$ UDNS_LOG_LEVEL=loud udns-server config check
invalid configuration: UDNS_LOG_LEVEL: log.level: unknown log level; use debug, info, warn or error
```

With more than one problem, each one goes on its own line after `invalid configuration:`.

With `--json`, the result is one line of JSON on the standard output, valid or not, shown here indented:

```json
{
  "valid": true,
  "file": "/etc/udns/server/config.yaml",
  "defaults": "host",
  "problems": [],
  "omitted": 0,
  "warnings": ["backup.key is not set: there are no automatic backups"],
  "keys": [
    {"key": "server.name", "env": "UDNS_SERVER_NAME", "value": "ns1.example.net",
     "source": "file /etc/udns/server/config.yaml:3:3", "secret": false}
  ]
}
```

| Field | Content |
|---|---|
| `valid` | whether the configuration is valid |
| `file` | the configuration file read; when invalid, the file looked for; `""` when no file was read |
| `defaults` | the set of defaults that applies, valid or not: `host` or `image` |
| `problems` | each problem as `where`, `key` and `message`; empty when valid |
| `omitted` | problems found beyond the first 50, not listed |
| `warnings` | warnings, as text; empty when invalid |
| `keys` | every key as `key`, `env`, `value`, `source` and `secret`, in the order of the configuration reference; empty when invalid |

## group

```text
udns-server group secret [--json]
udns-server group list   [--config <file>] [--search <text>] [--json]
udns-server group show   [--config <file>] [--json] <name>
udns-server group create [--config <file>] [--description <text>] [--disabled] [--allow-apex-ns] [--json] <name>
udns-server group delete [--config <file>] [--force] [--json] <name>
udns-server group attach [--config <file>] [--view <view>] [--position <n>] [--json] <group> <zone>
udns-server group detach [--config <file>] [--view <view>] [--materialize] [--json] <group> <zone>
```

- **`group secret`** generates a new cluster synchronization group secret: 32 random bytes from the system random
  generator, printed as 64 lowercase hexadecimal digits on one line. Set the same value as `sync.group_secret` on every
  server of the group. Keep it in a file readable only by the service user:

```sh
(umask 077 && udns-server group secret > /etc/udns/server/group.secret)
```

and point `sync.group_secret_file` (or `UDNS_SYNC_GROUP_SECRET_FILE`) to it. With `--json`, the output is
`{"secret":"<64 hexadecimal digits>"}`.

- **`group list`**, **`group show`**, **`group create`**, **`group delete`**, **`group attach`**, and **`group detach`**
  manage reusable Record Groups (`specs/021`, `D-0069`) online via `<data_dir>/udns.sock` when the server is running, or
  offline against `<data_dir>/udns.db` when stopped, recording CLI audit entries for every write:
  - `group list` lists record groups with status (`active`/`disabled`), RRset count, linked-zone count, and description
    (optionally filtered by `--search`).
  - `group show <name>` prints group metadata, stored RRsets, and linked zones/views.
  - `group create <name>` creates a new record group (optional `--description`, `--disabled`, `--allow-apex-ns`).
  - `group delete <name>` deletes a record group; refuses if still linked to any zone or view unless `--force` is passed
    to detach it atomically before deleting.
  - `group attach <group> <zone>` attaches `<group>` to primary `<zone>` (or named view `--view <view>`) at optional
    0-based priority index `--position <0..31>` (appends by default).
  - `group detach <group> <zone>` detaches `<group>` from `<zone>` (or `--view <view>`); passing `--materialize` copies
    the group's effective records into the target's own RRsets in the same atomic batch so DNS answers continue without
    interruption.

## status

```text
udns-server status [--config <file>] [--json]
```

Queries the running server over `<data_dir>/udns.sock` and prints its local state, software version, readiness,
synchronization state, group peers, active operational warnings (including `geoip_unavailable` when country views exist
without a loaded GeoIP database), GeoIP database state (`geoip.configured`, `geoip.loaded`, `geoip.updated_at`), TLS
certificate state, backup scheduler status, query-log state and debug mode state. Exits with 1 if the server is not
running or the local socket cannot be reached.

## server remove

```text
udns-server server remove [--config <file>] [--json] <name|id>
```

Removes a server from the synchronization group by its server ID or name, and writes a local audit record with origin
`cli`. A server cannot remove itself; run the command on another server in the group. Works online via `udns.sock` or
offline when the server is stopped.

## query-log

```text
udns-server query-log on  [--config <file>] [--zone <zone>] [--hours <1..72>] [--json]
udns-server query-log off [--config <file>] [--zone <zone>] [--json]
```

Enables or disables DNS query logging globally (local to this server, timed between 1 and 72 hours, default `1h`) or
for a specific zone (synchronized across the group; omit `--hours` for indefinite logging, or pass `1..72`). Deadlines
survive restarts and turn off automatically when they expire. See [Operational logs](logs.md#dns-query-logging).

## debug

```text
udns-server debug on  [--config <file>] [--hours <1..72>] [--json]
udns-server debug off [--config <file>] [--json]
```

Enables or disables temporary DNS and API debug logging (local to this server, 1–72 hours, default `1h`). Passwords,
tokens, cookies, TSIG secrets and DNSSEC private keys are never written to debug logs. See
[Operational logs](logs.md#debug-mode).

## backup

```text
udns-server backup create  [--config <file>] [--json]
udns-server backup list    [--config <file>] [--json]
udns-server backup verify  [--config <file>] [--json] <file>
udns-server backup restore [--config <file>] (--new-group | --zone <zone>) [--force] [--json] <file>
```

Manages encrypted local and S3-compatible backups (see [Backup and restoration](backup.md)):

- `backup create`: creates an encrypted backup immediately, rotates local copies, and uploads to S3 if configured. Talks
  to the running server via `udns.sock`, or opens the database offline if the server is stopped.
- `backup list`: lists backups stored in `<data_dir>/backups/` and, when configured, in S3, sorted newest first.
- `backup verify <file>`: decrypts and validates the backup file using `backup.key` without writing anything to disk.
- `backup restore <file> --new-group [--force]`: offline full restoration into `data_dir` with a fresh `master.key` and
  a fresh server identity (preserving DNSSEC keys and DS records). Refuses to overwrite existing data unless `--force`
  is passed.
- `backup restore <file> --zone <zone>`: extracts a single zone from the backup and applies it as a new `cli` edit so
  it propagates across the group. Talks to the running server via `udns.sock`, or applies offline when stopped.

## healthcheck

```text
udns-server healthcheck [--config <file>] [--timeout <duration>] [--json]
```

Asks the running server whether it is ready, first over the local Unix socket `<data_dir>/udns.sock` (`/readyz`), and
falling back to `/readyz` on `metrics.listen` when the socket is not available. Exits with 0 if the server is ready and
1 otherwise. A wildcard address, such as `:2055`, is reached on `127.0.0.1` (`[::1]` for `[::]`). `--timeout` limits
the wait for the answer (default `3s`). It is the health check of the Docker image, and fits monitoring probes.

```console
$ udns-server healthcheck
ready
$ udns-server healthcheck
udns-server healthcheck: cannot reach http://127.0.0.1:2055/readyz: dial tcp 127.0.0.1:2055: connect: connection refused
```

With `--json`, the output is one line with the fields `ready`, `url`, `status` (the HTTP status, or 0 without an answer)
and `error` (empty when ready):

```json
{"ready":true,"url":"unix:///data/udns.sock/readyz","status":200,"error":""}
```

## licenses

```text
udns-server licenses
```

Prints the Apache License 2.0 of `udns-server` and the third-party license notices for every Go package, embedded data
file and web interface module linked into this binary. The same notices are included in the Docker image at `/LICENSES`.

## version

Shows the version, the commit, the commit date, the Go version and the platform of the binary. The date is the date
of the commit the binary was built from, in UTC, so the same commit always reports the same date.

```console
$ udns-server version
udns-server 0.20.0
commit:   4f2c1d0e9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e
date:     2026-12-11T12:00:00Z
go:       go1.27.5
platform: linux/amd64
```

With `--json`, the same fields are printed as one line of JSON, shown here indented:

```json
{
  "version": "0.20.0",
  "commit": "4f2c1d0e9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e",
  "date": "2026-12-11T12:00:00Z",
  "go": "go1.27.5",
  "platform": "linux/amd64"
}
```

A binary built without release metadata reports version `dev`. Its commit and date come from the Git data recorded
by the Go toolchain: the commit, with `-dirty` appended when the working tree had changes, and the commit date. Without
Git data, both are `unknown`.

## Building from source

Requires the Go version in `go.mod`. Binaries are static and built without cgo:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/udns-server ./cmd/udns-server
```

Release builds inject the version, the commit and the commit date in UTC:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -buildvcs=false \
  -ldflags "-s -w -buildid= -X main.version=0.20.0 -X main.commit=$(git rev-parse HEAD) \
    -X main.date=$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)" \
  -o bin/udns-server ./cmd/udns-server
```

## zone

### `zone import`

```sh
udns-server zone import [--config <file>] [--zone <name>] [--format auto|bind|route53|cloudflare|gcp|azure|technitium] [--generate-mode dynamic|expand] [--overwrite] [--dry-run] [--json] <file>
```

Imports DNS records from a BIND RFC 1035 zone file or cloud JSON export (Route 53, Cloudflare, GCP, Azure, Technitium)
into an existing primary zone. Works with the server running (over `udns.sock`) or stopped (opening the local database
offline). Preserves `; disabled` and `; comment:` annotations (and Technitium `disabled`/`comments` fields) in zone
metadata so disabled RRsets remain excluded from DNS answers, DNSSEC signing, and AXFR. BIND `$GENERATE` directives are
imported as dynamic rules by default (`--generate-mode dynamic`), or statically expanded up to 4096 records with
`--generate-mode expand`. Apex `SOA` and `NS` records are never imported disabled (a warning is emitted instead). Use
`--dry-run` to validate without writing, and `--overwrite` to remove existing non-apex records (and existing dynamic
`$GENERATE` rules when importing dynamic rules) absent from the import file.

### `zone export`

```sh
udns-server zone export [--config <file>] [--output <file>] [--json] <zone>
```

Exports a primary or secondary zone as a standards-compliant RFC 1035 BIND zone file, writing to standard output (or
`--output <file>` with mode `0600`). Works with the server running (over `udns.sock`) or stopped (offline). Active and
disabled RRsets are emitted (inactive superseded RRsets are excluded), round-tripping `; disabled` and `; comment:`
annotations plus active own `$GENERATE` directives for primary zones.

### `zone check`

```sh
udns-server zone check [--zone <name>] [--format auto|bind|route53|cloudflare|gcp|azure|technitium] [--json] <file>
```

Validates a BIND RFC 1035 (including `$GENERATE` directives) or cloud JSON zone file offline without a running server.
Infers the zone origin from `$ORIGIN`, the first `SOA` owner name, or the file basename when `--zone` is omitted. Exits
`0` when valid (warnings do not fail validation), `1` on parse or zone validation errors, and `2` on usage errors.

### `zone mem`

```sh
udns-server zone mem [--config <file>] [--zone <name>] [--format <fmt>] [--denial nsec|nsec3] [--keys <n>] [--json] <zone|file>
```

Estimates in-memory footprint for a zone, aligned with `specs/006` (`dnssec.SizeOf`), handling BIND `$GENERATE`
directives cleanly and reporting active dynamic rule counts:

- When `<zone|file>` is an existing file on disk, parses it offline and reports unsigned memory, DNSSEC estimate for the
  chosen `--denial`/`--keys`, total bytes, dynamic rule count, and side-by-side NSEC vs NSEC3 estimates.
- Otherwise, queries the running server over `udns.sock` first (reporting the live served zone's unsigned memory,
  attached DNSSEC footprint or projected estimate if unsigned, active named views, and dynamic `$GENERATE` rule count)
  and falls back to opening the local database offline via `--config` when the server is stopped.

### `zone generate`

```sh
udns-server zone generate list [--config <file>] [--view <name>] [--json] <zone>
udns-server zone generate add [--config <file>] [--view <name>] [--directive <bind> | --mode range|cidr ...] [--linked-pair] [--linked-zone <zone>] [--dry-run] [--json] <zone>
udns-server zone generate delete [--config <file>] [--view <name>] [--id <rule-id>] [--json] <zone> [<rule-id>]
udns-server zone generate preview [--config <file>] [--view <name>] [--qname <name>] [--ip <addr>] [--type <rrtype>] [--directive <bind> | --mode ...] [--json] <zone>
```

Manages dynamic `$GENERATE` rules on a primary zone or named view (works with the server running over `udns.sock` or
stopped in offline mode; writes record `generate.create` and `generate.delete` entries in `audit_log` with origin `cli`):

- `list`: shows own and inherited paired rules together with operational warnings.
- `add`: creates a rule from a raw BIND directive (`--directive "$GENERATE 1-254 host-$ A 192.0.2.$"`) or structured
  flags (`--mode range` with `--start`/`--stop`/`--step`/`--lhs`/`--ttl`/`--type`/`--rhs`, or `--mode cidr` with
  `--cidr`/`--type`/`--template`/`--separator`), with optional `--priority`, `--disabled`, `--comment`, `--linked-pair`,
  `--linked-zone`, `--linked-view`, `--suppress-paired-override`, `--override-mode`, `--expand-in-xfr`, and `--dry-run`
  (validates and prints the first 5 and last 5 synthesized samples on both sides without writing).
- `delete`: deletes an own rule by ID (either as a second positional argument `<rule-id>` or via `--id <rule-id>`).
- `preview`: simulates runtime DNS lookup precedence (`explicit`, `generate`, `auto_ptr`, `wildcard`, `ent`, `nxdomain`),
  override flags, and paired forward↔reverse output for `--qname` and/or `--ip` (optionally evaluating an unsaved
  candidate rule).

### `zone resync` and `zone notify`

```sh
udns-server zone resync [--config <file>] [--timeout <duration>] [--json] <zone>
udns-server zone notify [--config <file>] [--timeout <duration>] [--json] <zone>
```

Talks to the running server over its local Unix socket (`udns.sock`, default `--timeout 30s`, max `10m`) to trigger an
immediate Secondary/Secondary Catalog refresh (`zone resync`) or send a manual RFC 1996 DNS NOTIFY for a Primary/Catalog
zone (`zone notify`). See [Zone transfers, Secondary zones and Catalog Zones](transfers.md).

## cert

Manage and pull automatic or manual zone and per-record TLS certificates (see [Zone certificates](zone-certificates.md)).

### `cert pull`

```sh
udns-server cert pull --url <url> --zone <zone> --out <dir> [--token <tok> | --token-file <file>] [--cert <id>] [--reload-cmd <cmd>] [--once | --watch --interval 5m] [--ca-file <pem>] [--json]
```

Downloads a certificate bundle over the HTTP API (`UDNS_API_URL` and `UDNS_API_TOKEN` environment variables are used
when `--url`/`--token` are omitted):

- Sends `If-None-Match` using the cached ETag in `<out>/.udns-etag`. On `304 Not Modified`, exits `0` without touching
  any files or running `--reload-cmd`.
- On `200 OK`, verifies all 6 SHA-256 digests (`privkey.pem`, `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`,
  `bundle_sha256`), validates `SHA256SUMS`, and verifies cryptographic public-key correspondence between the leaf
  certificate and private key (supporting both classical and Post-Quantum keys).
- Writes every file atomically (`tmp` + `chmod` + `fsync` + `rename`) with `0600` on `privkey.pem` and `0644` on
  `pubkey.pem`, `cert.pem`, `chain.pem`, `fullchain.pem`, `SHA256SUMS`, and `.udns-etag`, clears private-key memory
  buffers, and only then executes `--reload-cmd` via `sh -c`.
- Runs once by default (`--once`), or polls continuously on `--interval` (default `5m`) with `--watch`.

### `cert status` and `cert renew`

```sh
udns-server cert status --zone <zone> [--cert <id>] [--config <file>] [--json]
udns-server cert renew --zone <zone> [--cert <id>] [--config <file>] [--timeout 2m] [--json]
```

- `cert status`: queries the local running server over `udns.sock` (falling back to offline database inspection when
  the server is stopped) and prints certificate status, SANs, version, key algorithm, validity, ETag, and last error.
- `cert renew`: asks the running server over `udns.sock` to run an immediate delegation check, ACME issuance, or
  renewal for the specified zone or record certificate.

## completion

```sh
udns-server completion <bash|zsh>
```

Prints a shell completion script for Bash or Zsh covering all commands, subcommands, and options:

```sh
# Bash
udns-server completion bash | sudo tee /etc/bash_completion.d/udns-server >/dev/null

# Zsh
udns-server completion zsh > "${fpath[1]}/_udns-server"
```

### Docker image defaults

The Docker image has the same binary, with other defaults: configuration file `/data/config.yaml`, data folder `/data`
and ports 2053, 2080 and 2443 (with 2853 exposed for DoT/DoQ when enabled). Every command looks, once, at its start, for the file `/.udns-server-image`, which only
the image has:

| `/.udns-server-image` | Result |
|---|---|
| Does not exist | the defaults of a host installation |
| A regular file with the text `container` and a line end, as the image has it | the defaults of the image |
| Anything else: another text, not readable, a folder, a link | every command fails with exit code 1 and a message that names the file, even when nobody reads the standard error |

The file is in the root folder, where only root writes: a user without privileges cannot change the defaults of a
server. No environment variable and no option changes its path, and the configuration file and the `UDNS_*` variables
win over the defaults in both cases. On a host, never create this file. A binary copied from the image to a host uses
the defaults of a host.

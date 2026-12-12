# Configuration

Each server has a local configuration: addresses, folders, the group secret and retention periods. Zones, accounts
and permissions live in the database, not here. The configuration is not synchronized between servers.

A commented example with every key is in [deploy/examples/config.yaml](../deploy/examples/config.yaml).

## Where it is read from

The configuration is a YAML file plus `UDNS_*` environment variables. A variable takes precedence over the file.
A variable set to an empty value counts as not set: it neither overrides the file nor clears a value. The exception
are the listening addresses (`UDNS_DNS_LISTEN`, `UDNS_HTTP_LISTEN`, `UDNS_HTTPS_LISTEN`, `UDNS_SYNC_LISTEN` and
`UDNS_METRICS_LISTEN`): an empty value turns that service off, as in the file. To empty a list, use the file.

> **Docker Compose:** `UDNS_DNS_LISTEN: ${DNS_LISTEN:-}` passes an empty value when `DNS_LISTEN` is missing on the
> host, and so turns the DNS service off. For a listening address, give a default (`${DNS_LISTEN:-:2053}`) or leave
> the variable out. If every service ends up off this way, the server refuses to start and the message points to
> this case.

The file is the first one found among:

1. the `--config` option;
2. the `UDNS_CONFIG` variable;
3. `/etc/udns/server/config.yaml`, or `/data/config.yaml` in the Docker image.

The default file is optional: a server can be configured only with variables. A file named by `--config` or
`UDNS_CONFIG` must exist.

Sections are nested mappings: write `dns:` and, below it, `listen: ":53"`. A dotted name such as `dns.listen` is an
unknown key.

## Values

| Kind | Format | Examples |
|---|---|---|
| Duration | numbers with a unit: `s`, `m`, `h` or `d` | `30m`, `24h`, `90d`, `1h30m` |
| Size | a number with a unit: `B`, `KB`, `MB`, `GB` or `TB`, in powers of 1024 | `100MB`, `1GB` |
| Boolean | `true` or `false` | `true` |
| Address | `host:port`; the host may be omitted to listen on every address | `:53`, `127.0.0.1:2055`, `[::1]:53` |
| Network | an IP address or a CIDR network | `192.0.2.0/24`, `2001:db8::1` |
| List | a YAML list in the file; a comma-separated value in a variable | `[stdout, file]`; `stdout,file` |
| URL | an absolute `https://` or `http://` URL, without user name, password, query (`?`) or fragment (`#`) | `https://acme.example.net/dir` |

An empty address, in the file or in its variable, turns that service off. HTTPS starts only with a certificate file or ACME.
At least one of `dns.listen`, `http.listen`, `https.listen` and `sync.listen` must stay on: with all four off, the
server has nothing to serve and does not start. `metrics.listen` alone does not count.

## Secrets

The group secret, the first administrator password, the backup key and the S3 credentials are secrets. Each one
accepts a second form that points to a file holding only the secret: the `_file` key in YAML, or the `_FILE`
variable. The file holds the secret on a single line; its final line break is ignored. A file with more lines, or
with a NUL character, is refused, and so is a path that is not a regular file, such as a folder, a named pipe or a
device. Symbolic links are followed.

```yaml
sync:
  group_secret_file: /etc/udns/server/group.secret
```

```sh
UDNS_SYNC_GROUP_SECRET_FILE=/run/secrets/group_secret
```

- Setting both forms of a secret in the file, or both in the environment, is an error.
- A relative `_file` path in the YAML file is resolved against the folder of that file.
- A secret file, or a configuration file holding a secret, that the group or other users can access gets a warning.
  Use `chmod 600`.
- Secrets are never shown: the configuration output replaces them with `[redacted]`.

## Validation

The server does not start with an invalid configuration. Every problem is reported at once, with where it was found
(file, line and column, or variable name) and why:

```text
invalid configuration:
  /etc/udns/server/config.yaml:12:3: dns.listn: unknown key
  UDNS_LOG_LEVEL: log.level: unknown log level "loud"; use debug, info, warn or error
```

Refused:

- an unknown key in the file, or an unknown `UDNS_*` variable;
- a key defined twice, YAML anchors and aliases, and more than one YAML document;
- an explicit YAML tag that does not match the key, such as `!!binary`, or `!!int` on a name; `!!str` and `!!null`
  are accepted everywhere, `!!int` on numbers and `!!bool` on booleans; `!!null` with a value, as in `!!null text`,
  is refused, because YAML would discard the value;
- a configuration file that is not a regular file;
- an invalid value, even in the file when a variable overrides it;
- combinations that make no sense, listed below.

| Combination | Rule |
|---|---|
| `https.cert_file`, `https.key_file` | both or neither |
| `https.acme.enabled` | not with certificate files; requires `https.acme.accept_terms: true` and `https.listen` |
| `sync.peers` | requires `sync.group_secret` |
| `sync.group_secret_previous` | requires `sync.group_secret`, and must differ from it |
| `admin.username`, `admin.password` | both or neither; the password must not contain the user name |
| `auth.session_idle` | not longer than `auth.session_max` |
| `syslog-remote` destination | requires `log.syslog.address` |
| `backup.s3.*` | any S3 key requires `endpoint`, `bucket`, `access_key` and `secret_key` |
| addresses | two services cannot use the same TCP port on overlapping addresses |
| `dns.listen`, `http.listen`, `https.listen`, `sync.listen` | not all four empty |

Messages never repeat a secret. A message about a URL or an address shows at most its scheme and host, even when it
does not parse: never the user name, password, path, query or fragment. A YAML syntax error gives only the line, the
column and the kind of error, never text of the file. A long value is cut in the message. After 50 problems, the
rest are only counted, in a last line.

Quote a value that starts with a YAML special character, such as `!`, `*`, `&`, `%`, `@`, `` ` ``, `|`, `>`, `[`,
`{`, `"`, `'` or `#`: unquoted, YAML reads it as a tag, an alias, a comment or other syntax. A secret is the usual
case:

```yaml
admin:
  password: "!correct-horse-battery-staple"
```

Warnings do not stop the server: a missing `backup.key` (no automatic backups), a new group without
`sync.group_secret`, first administrator credentials on a server without `sync.new_group`, an unused
`log.syslog.address`, a metrics address reachable from other machines, an empty `dns.listen` (the server answers no
DNS queries), an empty `sync.listen` with `sync.peers` set (this server connects to the others, but they cannot
connect to it), and an empty `https.listen` with `https.cert_file` and `https.key_file` set (the certificate is not
used). A warning names the file position or the variable that turned the service off.

## Keys

Defaults marked "image" apply in the Docker image.

| Key | Variable | Default | Description |
|---|---|---|---|
| `server.name` | `UDNS_SERVER_NAME` | machine name | name in the group and in the ACME certificate; a host name |
| `data_dir` | `UDNS_DATA_DIR` | `/var/lib/udns/server`; image: `/data` | database, master key, logs and local backups |
| `dns.listen` | `UDNS_DNS_LISTEN` | `:53`; image: `:2053` | UDP and TCP address of the DNS service |
| `dns.rate_limit` | `UDNS_DNS_RATE_LIMIT` | `20` | identical responses per second and network; `0` turns it off |
| `dns.rate_limit_exempt` | `UDNS_DNS_RATE_LIMIT_EXEMPT` | empty | networks exempt from the limit |
| `http.listen` | `UDNS_HTTP_LISTEN` | `:80`; image: `:2080` | HTTP address |
| `http.trusted_proxies` | `UDNS_TRUSTED_PROXIES` | empty | proxies whose `X-Forwarded-*` headers are trusted |
| `https.listen` | `UDNS_HTTPS_LISTEN` | `:443`; image: `:2443` | HTTPS address |
| `https.cert_file` | `UDNS_HTTPS_CERT_FILE` | empty | PEM certificate |
| `https.key_file` | `UDNS_HTTPS_KEY_FILE` | empty | PEM private key |
| `https.acme.enabled` | `UDNS_HTTPS_ACME_ENABLED` | `false` | obtain the certificate of `server.name` by ACME |
| `https.acme.email` | `UDNS_HTTPS_ACME_EMAIL` | empty | contact address sent to the issuer |
| `https.acme.directory` | `UDNS_HTTPS_ACME_DIRECTORY` | empty: the default public issuer | ACME directory URL |
| `https.acme.accept_terms` | `UDNS_HTTPS_ACME_ACCEPT_TERMS` | `false` | accept the terms of service of the issuer |
| `sync.listen` | `UDNS_SYNC_LISTEN` | `:2054` | synchronization address |
| `sync.advertise` | `UDNS_SYNC_ADVERTISE` | empty: detected | `host:port` addresses where others reach this one |
| `sync.peers` | `UDNS_SYNC_PEERS` | empty | `host:port` addresses of servers already in the group |
| `sync.new_group` | `UDNS_SYNC_NEW_GROUP` | `false` | create a new group; only on the first server |
| `sync.group_secret` | `UDNS_SYNC_GROUP_SECRET` | empty | secret; at least 32 characters; required with other servers |
| `sync.group_secret_previous` | `UDNS_SYNC_GROUP_SECRET_PREVIOUS` | empty | secret; also accepted while replacing it |
| `admin.username` | `UDNS_ADMIN_USERNAME` | empty | first administrator, created only with `sync.new_group` |
| `admin.password` | `UDNS_ADMIN_PASSWORD` | empty | secret; 12 to 128 characters; changed at the first login |
| `auth.session_idle` | `UDNS_AUTH_SESSION_IDLE` | `30m` | web session idle time |
| `auth.session_max` | `UDNS_AUTH_SESSION_MAX` | `24h` | maximum web session time |
| `log.level` | `UDNS_LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |
| `log.service` | `UDNS_LOG_SERVICE` | `stdout` | destinations of service logs |
| `log.query` | `UDNS_LOG_QUERY` | `file` | destinations of query logs |
| `log.debug` | `UDNS_LOG_DEBUG` | `file` | destinations of debug logs |
| `log.file.dir` | `UDNS_LOG_FILE_DIR` | `logs` in `data_dir` | folder of the log files; relative to `data_dir` |
| `log.file.max_size` | `UDNS_LOG_FILE_MAX_SIZE` | `1GB` | size at which a log file is rotated |
| `log.file.max_age` | `UDNS_LOG_FILE_MAX_AGE` | `7d` | how long rotated log files are kept |
| `log.syslog.address` | `UDNS_LOG_SYSLOG_ADDRESS` | empty | remote syslog, such as `tls://logs.example.net:6514` |
| `metrics.listen` | `UDNS_METRICS_LISTEN` | `127.0.0.1:2055` | address of `/metrics`, `/healthz` and `/readyz` |
| `retention.history` | `UDNS_RETENTION_HISTORY` | `90d` | zone history |
| `retention.acme_history` | `UDNS_RETENTION_ACME_HISTORY` | `7d` | `_acme-challenge` changes in the history |
| `retention.access` | `UDNS_RETENTION_ACCESS` | `365d` | web and API access records |
| `retention.audit` | `UDNS_RETENTION_AUDIT` | `365d` | audit of accounts and servers |
| `retention.sync_min` | `UDNS_RETENTION_SYNC_MIN` | `7d` | minimum time batches and deletion marks are kept |
| `retention.profiles` | `UDNS_RETENTION_PROFILES` | `7d` | diagnostic profiles |
| `backup.key` | `UDNS_BACKUP_KEY` | empty | secret; 32 bytes, as 64 hex digits or base64; required for backups |
| `backup.schedule` | `UDNS_BACKUP_SCHEDULE` | `03:00` | daily start time, `HH:MM` in UTC |
| `backup.local.keep` | `UDNS_BACKUP_LOCAL_KEEP` | `7` | local copies kept |
| `backup.s3.endpoint` | `UDNS_BACKUP_S3_ENDPOINT` | empty | `https://` or `http://` URL of the S3 service |
| `backup.s3.bucket` | `UDNS_BACKUP_S3_BUCKET` | empty | bucket name |
| `backup.s3.prefix` | `UDNS_BACKUP_S3_PREFIX` | empty | path in the bucket; copies go to `<prefix>/<server name>/` |
| `backup.s3.region` | `UDNS_BACKUP_S3_REGION` | empty | region, such as `us-east-1` |
| `backup.s3.access_key` | `UDNS_BACKUP_S3_ACCESS_KEY` | empty | secret |
| `backup.s3.secret_key` | `UDNS_BACKUP_S3_SECRET_KEY` | empty | secret |
| `backup.s3.max_age` | `UDNS_BACKUP_S3_MAX_AGE` | `30d` | copies in S3 older than this are removed |

Log destinations are `file`, `syslog` (the local socket), `syslog-remote` and `stdout`. An empty list discards that
type of log.

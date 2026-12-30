# Docker

The Docker image holds the same static binary as a host installation, with the same SHA-256, for Linux amd64 and arm64
([Checking the binary](#checking-the-binary)). It is built from the `Dockerfile` at the repository root. For production
deployments, see [Installation](installation.md) and the three hardened Compose examples in `deploy/examples/`:

- [Direct HTTPS with published ports](../deploy/examples/direct/README.md) (`deploy/examples/direct/`)
- [Behind a Traefik reverse proxy](../deploy/examples/traefik/README.md) (`deploy/examples/traefik/`)
- [Host networking on Linux](../deploy/examples/host-network/README.md) (`deploy/examples/host-network/`, preserving DNS client source IPs)

For a synchronized group of three servers on one machine during development, `make dev-up` builds the image
and starts the group (`udns1` starts the group; `udns2` and `udns3` join by initial copy and synchronize in full mesh), and `make dev-down` stops it (`make dev-down DATA=1` also removes its data); without `make`,
`docker compose up --build -d` does the same once the secrets are set. See
[Development group](../deploy/dev/README.md), [Synchronization](sync.md) and [Development checks](development.md), where `make containers` proves
the limits of the containers and live multi-server synchronization.

## The image

| Item | Value |
|---|---|
| Base | `scratch`: the binary, the CA certificates, `/.udns-server-image`, `/LICENSES` and `/data`; no shell, no package manager |
| Read-only files | `/etc`, `/usr/local/bin`, `/.udns-server-image` and `/LICENSES`, owned by root, folders readable by every user (see below) |
| User | 10001, not root |
| Writable folder | `/data`, a volume with the configuration and the data |
| Configuration file | `/data/config.yaml` (optional, see [Configuration](configuration.md)) |
| Ports | DNS 2053 (UDP and TCP), HTTP 2080 (TCP), HTTPS 2443 (TCP, plus UDP when DoH HTTP/3 is active), DoT 2853 (TCP, optional when `dot.listen` is set), DoQ 2853 (UDP, optional when `doq.listen` is set), synchronization 2054 (TCP) |
| Metrics and health | 2055, on `127.0.0.1` inside the container |
| Entry point | `udns-server`, with `serve` as the default command |
| Health check | `udns-server healthcheck`, every 10 seconds |
| Stop | `SIGTERM`; the server stops within 10 seconds |

The folders of `/etc` are readable by every user, so that the server reads the CA certificates and the
`/etc/resolv.conf` and `/etc/hosts` that Docker mounts.

The defaults of the image (configuration file, data folder and ports) are not environment variables: a `config.yaml` in
`/data` is never overridden by the image. The binary uses them because it finds the file `/.udns-server-image`
([Docker image defaults](cli.md#docker-image-defaults)), also in `docker exec`, in the health check and with another
entry point. Do not mount anything over that file: with another content in it, every command fails. An image of your
own that copies only the binary has the defaults of a host; build it on top of this image instead.

Any `udns-server` command runs in place of `serve`:

```sh
docker run --rm tmsoftbrasil/udns-server version
docker run --rm tmsoftbrasil/udns-server licenses
docker run --rm tmsoftbrasil/udns-server group secret
```

Run the container with a read-only root and no capabilities. The server needs to write only to `/data`, which must
be writable by user 10001; a named volume gets the right owner from the image. The server uses no shared memory, no
message queues and no semaphores, so the example below closes them all:

- `--ipc none` gives the container a private IPC namespace without `/dev/shm`, the writable tmpfs that Docker
  otherwise mounts in every container.
- `--ulimit msgqueue=0` alone keeps the kernel from creating a POSIX message queue, by `mq_open` or by a file in
  `/dev/mqueue`. Docker still mounts the message queue file system on `/dev/mqueue`, writable by every user; the
  read-only tmpfs over it is an extra layer, which makes the mount itself read-only.
- The `--sysctl kernel.*` options set the System V IPC limits of that private namespace to 0. They apply to this
  container only, and its user cannot change them. Without them, user 10001 can create shared memory segments,
  message queues and semaphores, up to the default limits of the kernel.

| Inter-process resource | In the container |
|---|---|
| `/dev/shm` | does not exist |
| POSIX message queue, by `mq_open` | refused (`EMFILE`) |
| POSIX message queue, by a file in `/dev/mqueue` | refused (`EROFS`, read-only file system) |
| System V shared memory (`shmget`) | refused (`EINVAL`) |
| System V message queues (`msgget`) | refused (`ENOSPC`) |
| System V semaphores (`semget`) | refused (`EINVAL`) |
| Pipes, Unix and network sockets, signals | allowed |
| Memory files (`memfd_create`), shared anonymous memory | allowed; counted in the memory limit of the container |

```sh
docker run -d --name udns --read-only --cap-drop ALL --security-opt no-new-privileges:true --ipc none \
  --tmpfs /run:rw,noexec,nosuid,nodev --tmpfs /tmp:rw,noexec,nosuid,nodev \
  --tmpfs /dev/mqueue:ro,noexec,nosuid,nodev,size=4k,mode=0555 --ulimit msgqueue=0 \
  --sysctl kernel.shmmax=0 --sysctl kernel.shmall=0 --sysctl kernel.shmmni=0 \
  --sysctl kernel.msgmax=0 --sysctl kernel.msgmnb=0 --sysctl kernel.msgmni=0 --sysctl 'kernel.sem=0 0 0 0' \
  --cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
  --log-driver local --log-opt max-size=10m --log-opt max-file=3 \
  -v udns-data:/data -p 53:2053/udp -p 53:2053/tcp \
  -e UDNS_SYNC_NEW_GROUP=true \
  tmsoftbrasil/udns-server
```

The command above publishes only the DNS port. For the [web interface](web-interface.md#opening-it), API and DoH,
publish also `-p 443:2443/tcp` (and `-p 443:2443/udp` for DoH over HTTP/3 when `UDNS_DOH_ENABLED=true`), with a
certificate in the volume and `UDNS_HTTPS_CERT_FILE` and `UDNS_HTTPS_KEY_FILE`; or put the container in the network of
a reverse proxy, which speaks HTTP to the port 2080, with the address of the proxy in `UDNS_TRUSTED_PROXIES`. For DoT
and DoQ, publish `-p 853:2853/tcp` (`UDNS_DOT_LISTEN=:2853`) and `-p 853:2853/udp` (`UDNS_DOQ_LISTEN=:2853`). At a
published HTTP port the page opens and the sign-in is refused.

## First administrator

With an empty volume, the command above starts a new group (`UDNS_SYNC_NEW_GROUP=true`) without an administrator
account, so nobody can sign in to the web interface or the API. On the first server of the group, also set
`admin.username` and `admin.password` to create the [first administrator](accounts.md#first-administrator).

Do not pass the password on the command line (such as `-e UDNS_ADMIN_PASSWORD=...`): that records it in the shell
history and in the process list. Instead, write both variables into a temporary file readable only by you (mode `0600`)
and pass it with `--env-file`:

```sh
(umask 077 && {
  echo "UDNS_ADMIN_USERNAME=admin"
  echo "UDNS_ADMIN_PASSWORD=$(openssl rand -base64 18)"
} > first-admin.env)
```

To choose the temporary password yourself, edit `first-admin.env` directly instead of running `openssl rand`; it must
follow the [password rules](accounts.md#passwords) (12 to 128 characters, without the user name and not a common
password). You can also set `UDNS_ADMIN_USERNAME` and `UDNS_ADMIN_PASSWORD_FILE` (or `admin.username` and
`admin.password_file` in `/data/config.yaml`, see [Secrets](configuration.md#secrets)) pointing to a single-line file
readable only by user 10001 (mode `0600`), or pass `-e UDNS_ADMIN_PASSWORD` without a value from an exported
environment variable that was not typed into the shell history.

Start the first server on the empty volume with `--env-file first-admin.env`, `-e UDNS_SYNC_NEW_GROUP=true`, and either
HTTPS (with a certificate and key readable by user 10001) or a trusted reverse proxy (`UDNS_TRUSTED_PROXIES`):

```sh
docker run -d --name udns --read-only --cap-drop ALL --security-opt no-new-privileges:true --ipc none \
  --tmpfs /run:rw,noexec,nosuid,nodev --tmpfs /tmp:rw,noexec,nosuid,nodev \
  --tmpfs /dev/mqueue:ro,noexec,nosuid,nodev,size=4k,mode=0555 --ulimit msgqueue=0 \
  --sysctl kernel.shmmax=0 --sysctl kernel.shmall=0 --sysctl kernel.shmmni=0 \
  --sysctl kernel.msgmax=0 --sysctl kernel.msgmnb=0 --sysctl kernel.msgmni=0 --sysctl 'kernel.sem=0 0 0 0' \
  --cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
  --log-driver local --log-opt max-size=10m --log-opt max-file=3 \
  -v udns-data:/data -v /path/to/certs:/certs:ro -p 53:2053/udp -p 53:2053/tcp -p 443:2443 \
  -e UDNS_SYNC_NEW_GROUP=true \
  -e UDNS_HTTPS_CERT_FILE=/certs/cert.pem -e UDNS_HTTPS_KEY_FILE=/certs/key.pem \
  --env-file first-admin.env \
  tmsoftbrasil/udns-server
```

1. Open the [web interface](web-interface.md#opening-it) over HTTPS (or through the reverse proxy) and sign in with the
   user name and temporary password from `first-admin.env`.
2. Change the password at the first access: until it is changed, the session cannot be used for anything else
   ([First administrator](accounts.md#first-administrator)).
3. Remove both `admin.username` and `admin.password` once the password is changed: stop and remove the container, delete
   `first-admin.env` (or any temporary password file), and start the container again with the same volume
   (`-v udns-data:/data`) and without `--env-file first-admin.env` (nor `UDNS_ADMIN_USERNAME`, `UDNS_ADMIN_PASSWORD`,
   `UDNS_ADMIN_PASSWORD_FILE` or the `admin` keys in `/data/config.yaml`):

```sh
docker stop udns && docker rm udns
rm -f first-admin.env
docker run -d --name udns --read-only --cap-drop ALL --security-opt no-new-privileges:true --ipc none \
  --tmpfs /run:rw,noexec,nosuid,nodev --tmpfs /tmp:rw,noexec,nosuid,nodev \
  --tmpfs /dev/mqueue:ro,noexec,nosuid,nodev,size=4k,mode=0555 --ulimit msgqueue=0 \
  --sysctl kernel.shmmax=0 --sysctl kernel.shmall=0 --sysctl kernel.shmmni=0 \
  --sysctl kernel.msgmax=0 --sysctl kernel.msgmnb=0 --sysctl kernel.msgmni=0 --sysctl 'kernel.sem=0 0 0 0' \
  --cpus 1 --memory 256m --memory-swap 256m --pids-limit 256 --ulimit nofile=4096:8192 \
  --log-driver local --log-opt max-size=10m --log-opt max-file=3 \
  -v udns-data:/data -v /path/to/certs:/certs:ro -p 53:2053/udp -p 53:2053/tcp -p 443:2443 \
  -e UDNS_HTTPS_CERT_FILE=/certs/cert.pem -e UDNS_HTTPS_KEY_FILE=/certs/key.pem \
  tmsoftbrasil/udns-server
```

The account stays in the database in `/data` and keeps working with the new password; once `/data` has data,
`UDNS_SYNC_NEW_GROUP=true` is no longer needed either. While `admin.username` and `admin.password` remain set with an
active administrator already in the group, every start of the server logs a warning
([First administrator](accounts.md#first-administrator)).

To add more servers to the group, set `UDNS_SYNC_GROUP_SECRET` (or `UDNS_SYNC_GROUP_SECRET_FILE`) on every container,
publish or route TCP port `2054` between the servers (restricted in the firewall to group members), set
`UDNS_SYNC_ADVERTISE` to each server's reachable `ip:2054`, and set `UDNS_SYNC_PEERS` on joining servers without
`UDNS_SYNC_NEW_GROUP`. Joining containers start in the `waiting` state until their first copy completes and then
become `healthy` automatically. See [Synchronization](sync.md) for group formation and zero-downtime secret rotation
with `SIGHUP` (`docker kill -s HUP <container>`).

## Checking the binary

The binary inside the image is the exact release binary, with the SHA-256 listed in `SHA256SUMS`. Take it out of the
image without running it and compare:

```sh
docker create --name udns-check --platform linux/amd64 tmsoftbrasil/udns-server:0.19.0
docker cp udns-check:/usr/local/bin/udns-server udns-server_0.19.0_linux_amd64
docker rm udns-check
grep linux_amd64 SHA256SUMS | sha256sum -c -
```

On macOS, which may not have `sha256sum`, the last line is:

```sh
grep linux_amd64 SHA256SUMS | shasum -a 256 -c -
```

The last command prints `udns-server_0.19.0_linux_amd64: OK`. Do the same with `arm64` in the four lines for the other
platform; the machine does not have to be of that platform.

## Building

```sh
docker build -t udns-server:local .
```

The build runs `go vet` and every Go test on Linux, as user 10001 and without network access to module proxies,
before it compiles the binary: a failing test stops the build. The web interface is built with `npm ci`, without the
install scripts of the packages, and `npm run build`, and embedded in the binary.

The build context is an allowlist, in `.dockerignore`: only `go.mod`, `go.sum`, `cmd/`, `internal/`, `web/`, two
files of `deploy/` and one of `docs/` reach the build. The two files of `deploy/` are the configuration example,
`deploy/examples/config.yaml`, and the configuration of the development group, `deploy/dev/config.yaml`: the tests
check that both are valid. The file of `docs/` is [logging.md](logging.md): the tests of `internal/log` check that it
shows the redaction lists and the memory charged per record as the code has them. None of the three goes into the
image. Nothing else of `deploy/` or `docs/` gets in: not `.env`, `.env.local`, the Compose file, the READMEs or the
other pages.

When a new test reads a file outside `cmd/`, `internal/` and `web/`, the build fails in the test stage until that file
reaches it: add the file by its full path to the allowlist at the top of `.dockerignore` (never a whole folder), copy
it in the `source` stage of the `Dockerfile` next to the others, and list it here. In the same commit, make the same
changes in `wantDockerignore`, `wantDockerfile` and `contextOutside`, in `test/containers/`: `make check` and
`make containers` compare the two files with them ([The containers step](development.md#the-containers-step)). Then
check that `docker build --no-cache --target test .` passes.

Inside these folders, the files that Git ignores stay out too. The names below match at any depth and in any case
(`id_rsa`, `ID_RSA`, `x.key.old`); `.gitignore` and `.dockerignore` list them all:

| Kind | Examples |
|---|---|
| Local configuration and credentials | `.env`, `.env.local`, `.env-local`, `.env_local`, `env.local`, `.envrc`, `prod.env`, `secrets.yaml`, `secrets.json`, `credentials.json` |
| Keys, key stores and certificates | `*.key`, `*.pem`, `*.p12`, `*.pkcs8`, `*.jks`, `*.kdbx`, `K*.private` (DNSSEC keys of BIND), `id_rsa`, `*.crt`, `*.der`, and their copies (`x.key.bak`, `x.crt.old`, `id_rsa.old`) |
| Access files | `*.token`, `*.secret`, `*.password` and their copies (`x.token.old`, `group.secret.old`, `admin.password.old`), `.netrc`, `.npmrc` (except `web/.npmrc`), `htpasswd`, `kubeconfig` |
| Databases and backups | `*.db`, `*.sqlite`, `*.mmdb` and their copies (`udns.db.1`, `udns.db-wal`, `udns.db_old`, `x.db.gz`); `*.dump`, `*.bak`, `*.udnsbak` and compressed `*.sql` (`.gz`, `.bz2`, `.xz`, `.zst`, `.zip`, `.7z`, `.lz4`), with their copies (`x.dump.1`, `x.sql.gz.1`, `x.udnsbak.old`); `*backup*` archived or compressed (`backup.tar`, `backup.tar.xz`, `backup.tgz`, `backup.zip`, `backup.7z`, `backup.zst`); encrypted files (`*.enc`, `*.age`, `*.gpg`, such as `backup.enc` or `backup.json.enc`) and `*backup*.asc` |
| Logs, profiles, build output, editor copies | `*.log`, `*.prof`, `*.pprof`, `*.heapsnapshot` and their copies (`service.log.1`, `service.log.gz`, `service.log-20261212`, `cpu.prof.1`, `x.heapsnapshot.1`), `*.test`, `coverage.*`, `node_modules/`, `master.key~`, `.env.swp`, `#master.key#`, `.#master.key` |

The `*.sql` migrations and the public keys (`id_rsa.pub`) are not left out. Code files whose name looks like a key
(`id_rsa.go`, `foo.key.go`, `x.pem.ts`, `key.pem.md`) are versioned, and they reach the build from the source folders
`cmd/`, `internal/` and `web/src/`: this holds for the extensions `.go`, `.ts`, `.tsx`, `.js`, `.css` and `.md`, in
lower case.

Some names are in neither file on purpose, because a legitimate file may have them, so Git versions them and they
reach the build like any other file: `dump.sql` and `backup.sql` (the migrations are `*.sql`), any other `*.asc` (it
may be a public key), a backup with no extension (`udns-backup-20261212`), and generic names of other tools, such as
`acme.json`, `terraform.tfstate`, `core` or `*.pcap`. Keep such files out of the repository yourself, for instance in
`tmp/`, which both files leave out.

A folder or a file named `secrets` or `logs` stays out of Git and of the build, with everything in it, except in the
source folders, at any depth, where these are legitimate names (`internal/x/secrets/`, `web/src/pages/logs/`). There,
the code files of such a folder and of its subfolders, with the same extensions, are versioned and reach the build;
any other file in it, such as `secrets/prod.txt` or `logs/service.log`, stays out. In Git, these folders and their
subfolders also come back when only your global ignore file or `.git/info/exclude` leaves them out: with `build/` in
the global ignore, the code files of `internal/x/logs/build/` show in `git status`, while `internal/x/build/` stays
out.

A folder named like a secret, a database, a log or an editor copy (`internal/dd.key/`, `cmd/dd.db/`,
`internal/coverage.d/`, `internal/x/secrets/node_modules/`) stays out of Git and of the build with everything in it,
code files too.

Three differences remain between the two files, all of files that Git versions but that stay out of the build:
`.env.example`; a code file named like a key elsewhere in `web/` (such as `web/foo.key.ts` or `web/x.log.ts`); and
the files of a `.claude` folder outside the root other than its local files (such as `web/.claude/agents/x.md`):
both files leave out `settings.local.json` and `worktrees/` of any `.claude` folder, and the build leaves out the
whole folder. A `.vscode` folder stays out of both in any folder; Git keeps only the `.vscode/extensions.json` of the
root, which is outside the build anyway.

A test that needs a file with one of these names, such as a test certificate in `testdata/`, gets an exception with
the full path at the end of both files, after every other pattern. In `.gitignore` the path starts with a slash:

```text
# end of .gitignore
!/internal/<package>/testdata/server.crt

# end of .dockerignore
!internal/<package>/testdata/server.crt
```

The line of `.dockerignore` also goes, at the same place, in `wantDockerignore`
(`test/containers/dockerignore_want_test.go`), in the same commit: `make check` fails while the two differ
([The containers step](development.md#the-containers-step)).

An exception does not work inside a folder that Git ignores, such as a `logs/` folder outside the source folders
(`test/e2e/logs/`) or a folder named like a secret (`internal/<package>/testdata/x.key/`): put the file in a folder
with another name. Inside `cmd/`, `internal/` and `web/src/`, a `logs/` or `secrets/` folder is not ignored, so an
exception for `internal/<package>/testdata/logs/server.crt` works. gitleaks still checks the content of the file: see
[Fake keys in tests](development.md#fake-keys-in-tests).

The same exception is needed by test fixtures or examples that use one of these names:

| File | Caught by |
|---|---|
| An example environment file of an installation, such as `deploy/examples/udns.env` | `*.env` |
| A test backup in `testdata/`, such as `backup.tar.gz`, `backup-1.zip`, `backup.tar.zst` or an encrypted `backup.enc`, for the restore tests | `*backup*` archives, `*.enc`, `*.age`, `*.gpg` |
| An expected output (golden file) in `testdata/`, such as `query.out`, `service.log` or a rotated `service.log.1` | `*.out`, `*.log`, `*.log.*` |
| A test key or certificate (`server.crt`, `server.key`), a DNSSEC key pair of BIND (`K*.key`, `K*.private`) or a TSIG key file (`tsig.key`) | `*.crt`, `*.key`, `*.private` |
| A test GeoIP base (`*.mmdb`) or a test database (`*.db`) | `*.mmdb`, `*.db` |

A file outside `cmd/`, `internal/` and `web/`, such as the example in `deploy/examples/`, needs only the line in
`.gitignore`, unless a test reads it: then it also needs its line in the allowlist and in the `Dockerfile`, and the
same lines in the tests, as said above.

A release build passes the version, the commit and the commit date in UTC, shown by `udns-server version` and in
the image labels. Without them, the version is `dev` and the commit and date are `unknown`:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=0.19.0 \
  --build-arg COMMIT="$(git rev-parse HEAD)" \
  --build-arg DATE="$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)" \
  -t tmsoftbrasil/udns-server:0.19.0 .
```

From a clone without changes, at the commit of a version and with its `VERSION`, `COMMIT` and `DATE`, this gives the
binary of the release, byte by byte ([Artifacts of a version](development.md#artifacts-of-a-version)).

The base images of the build stages are pinned by digest at the top of the `Dockerfile`.

# Development group

Three udns-server instances in Docker, in one synchronized group, for development and failure tests. `udns1` starts the
group (`sync.new_group`) and creates the first administrator; `udns2` and `udns3` start in the waiting state, receive the
initial copy from the servers before them over TLS 1.3 on port 2054, and then form a full mesh where edits on any server
propagate to the others. If you have volumes left over from an older version where `udns2` and `udns3` had their own
groups, clear them once with `make dev-down DATA=1`.
See [Docker](../../docs/docker.md) for the image and [Synchronization](../../docs/sync.md) for the protocol.

## Running

From the repository root:

```sh
make dev-up            # builds the image, running the tests, starts udns1, udns2 and udns3 and waits until healthy
make dev-down          # stops the group and removes its containers and network; the data volumes stay
make dev-down DATA=1   # also removes the data volumes
```

`make dev-up` runs Compose with `COMPOSE_ENV_FILES=.env,.env.local` and waits up to 120 seconds for the three servers
to become healthy. When `.env.local` does not exist, it creates it with test secrets generated on your machine,
readable only by you (mode 0600), and never prints them; see [Secrets](#secrets) to use your own. `make containers`
proves the limits of the containers and the exit criterion of phase F0 on a group of its own, which never touches
this one; see [Development checks](../../docs/development.md).

Without `make`, run Compose yourself, with the secrets in `.env.local` (see below):

```sh
export COMPOSE_ENV_FILES=.env,.env.local
docker compose up --build -d   # builds the image, running the tests, and starts udns1, udns2 and udns3
docker compose ps              # each server becomes "healthy" once it is ready
docker compose logs -f udns1   # service logs on the standard output
docker compose stop            # each server stops within 10 seconds
docker compose down -v         # removes the containers, the network and the data volumes
```

## Secrets

The group needs three secrets, which have no default value and never go in a versioned file. They live in
`.env.local` at the repository root, readable only by you; Git ignores it, and it never reaches the image build.
`make dev-up` creates it with test values when it is missing. To set your own values, create it before:

```sh
docker build -t udns-server:local .
(umask 077 && {
  echo "UDNS_SYNC_GROUP_SECRET=$(docker run --rm udns-server:local group secret)"
  echo "UDNS_ADMIN_PASSWORD=$(openssl rand -base64 18)"
  echo "UDNS_BACKUP_KEY=$(docker run --rm udns-server:local group secret)"
} > .env.local)
```

With a local build of the binary, `udns-server group secret` does the same as the `docker run` lines.

| Variable | Content | Used by |
|---|---|---|
| `UDNS_SYNC_GROUP_SECRET` | group secret, 64 hexadecimal digits | the three servers |
| `UDNS_ADMIN_PASSWORD` | password of the first administrator, `admin`; 12 to 128 characters | `udns1` |
| `UDNS_BACKUP_KEY` | backup key, 64 hexadecimal digits | the three servers |

Docker Compose reads `.env.local` only when told to: `make dev-up` and `make dev-down` do it, and with Compose alone
you set `COMPOSE_ENV_FILES=.env,.env.local` in the shell. Without a secret, Compose stops before creating anything
and names the missing variable:

```text
error while interpolating services.udns1.environment.UDNS_SYNC_GROUP_SECRET: required variable
UDNS_SYNC_GROUP_SECRET is missing a value: generate it with 'udns-server group secret', put it in .env.local
and run with COMPOSE_ENV_FILES=.env,.env.local (see deploy/dev/README.md)
```

## Ports

The non-secret values (image name, limits and ports) come from `.env` at the root, in `DEV_*` variables that only
Compose reads; the `UDNS_*` prefix is kept for the variables that the server reads. Ports are published only on
`127.0.0.1`:

| Server | DNS (UDP and TCP) | HTTP |
|---|---|---|
| `udns1` | 12053 | 12080 |
| `udns2` | 22053 | 22080 |
| `udns3` | 32053 | 32080 |

The servers start without zones, so each one answers `REFUSED` to every question:

```console
$ dig @127.0.0.1 -p 12053 www.example.com +noall +comments | grep status
;; ->>HEADER<<- opcode: QUERY, status: REFUSED, id: 30921
```

The HTTP port has the [web interface](../../docs/web-interface.md), at `/`, and the [API](../../docs/api.md), at
`/api/v1`. A login from your machine reaches the server from the address of
the Docker network, over HTTP, and is refused: passwords and tokens need HTTPS, or a proxy in `http.trusted_proxies`.
Once synchronized, accounts, zones, records and TSIG keys exist on all three servers.

HTTPS (2443) is not published: it starts only with a certificate. Synchronization (2054) stays on the internal
network of the group. Metrics and health (2055) listen on `127.0.0.1` inside each container, where the health check
reads them.

## Configuration

[config.yaml](config.yaml) holds what the three servers share and is mounted read-only at `/data/config.yaml`, the
default file of the image. What differs between them comes from `UDNS_*` variables in
[docker-compose.yml](docker-compose.yml), which take precedence over the file.

On Linux, if the repository was cloned or checked out under a restrictive umask such as `077`, `deploy/dev/config.yaml`
gets mode `0600` owned by your account and container user `10001` cannot read `/data/config.yaml`. Grant read permission
on that file alone before starting the group:

```sh
chmod 0644 deploy/dev/config.yaml
```

`deploy/dev/config.yaml` holds no secrets, and Docker bind-mounts the file inode directly, so your account umask and the
permissions of the repository and home directories can stay `0700` (no machine-wide permission change is needed).

Service logs go to the standard output
and to `/data/logs/service.log` in the volume of each server. The `docker compose` commands below need
`COMPOSE_ENV_FILES=.env,.env.local` in the shell, as in [Running](#running):

```sh
docker compose cp udns1:/data/logs/service.log - 2>/dev/null | tar -xOf -
```

The image has no shell: `docker compose exec` runs only `udns-server` commands, such as
`docker compose exec udns1 udns-server healthcheck`.

## Containers

Every container runs as user 10001 with a read-only root, no capabilities and `no-new-privileges`, tmpfs on `/run`
and `/tmp` (`noexec,nosuid,nodev`), no `/dev/shm` (`ipc: none`), 1 CPU, 256 MB of memory without swap, 256
processes, 4096 (soft) and 8192 (hard) open files, and the `local` log driver with 3 files of 10 MB. Only `/data`, a
named volume per server, is writable, besides the tmpfs on `/run` and `/tmp`.

The server uses no shared memory, no message queues and no semaphores, and the containers allow none of them:

- `ipc: none` gives each container a private IPC namespace without `/dev/shm`.
- The `msgqueue` limit of 0 alone keeps the kernel from creating a POSIX message queue, by `mq_open` (`EMFILE`) or
  by a file in `/dev/mqueue`. Docker still mounts the message queue file system there, writable by every user, even
  with `ipc: none`; the empty read-only tmpfs over it is an extra layer, which makes the mount itself read-only
  (`EROFS`).
- The `sysctls` set the System V IPC limits of the namespace to 0: `shmget` and `semget` fail with `EINVAL` and
  `msgget` with `ENOSPC`. The user of the container cannot change them.

Pipes, Unix and network sockets and signals still work, as do memory files (`memfd_create`) and shared anonymous
memory, which count against the memory limit of the container. See [Docker](../../docs/docker.md) for the same
options in `docker run`.

`docker compose config` shows the limits of every service. To change a limit or a port for one run, set its `DEV_*`
variable in the shell, which takes precedence over `.env`:

```sh
DEV_MEM_LIMIT=512m DEV1_HTTP_PORT=12180 make dev-up
DEV_MEM_LIMIT=512m DEV1_HTTP_PORT=12180 docker compose up -d   # without make, with COMPOSE_ENV_FILES set
```

The Go runtime raises the soft limit of open files of its own process at start, up to the hard limit, so
`udns_process_max_fds` reports about 8192 even though the container starts the process with 4096.

# Docker

The Docker image holds the same static binary as a host installation, for Linux amd64 and arm64. It is built from
the `Dockerfile` at the repository root. For a group of three servers on one machine, see
[Development group](../deploy/dev/README.md).

## The image

| Item | Value |
|---|---|
| Base | `scratch`: the binary, the CA certificates and `/data`; no shell, no package manager |
| Read-only files | `/etc` and `/usr/local/bin`, owned by root, folders readable by every user (see below) |
| User | 10001, not root |
| Writable folder | `/data`, a volume with the configuration and the data |
| Configuration file | `/data/config.yaml` (optional, see [Configuration](configuration.md)) |
| Ports | DNS 2053 (UDP and TCP), HTTP 2080, HTTPS 2443, synchronization 2054 |
| Metrics and health | 2055, on `127.0.0.1` inside the container |
| Entry point | `udns-server`, with `serve` as the default command |
| Health check | `udns-server healthcheck`, every 10 seconds |
| Stop | `SIGTERM`; the server stops within 10 seconds |

The folders of `/etc` are readable by every user, so that the server reads the CA certificates and the
`/etc/resolv.conf` and `/etc/hosts` that Docker mounts.

The defaults of the image (configuration file, data folder and ports) are part of the binary, chosen when it is
built, not environment variables: a `config.yaml` in `/data` is never overridden by the image. Any `udns-server`
command runs in place of `serve`:

```sh
docker run --rm ghcr.io/patrickbrandao/udns-server version
docker run --rm ghcr.io/patrickbrandao/udns-server group secret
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
  ghcr.io/patrickbrandao/udns-server
```

## Building

```sh
docker build -t udns-server:local .
```

The build runs `go vet` and every Go test on Linux, as user 10001 and without network access to module proxies,
before it compiles the binary: a failing test stops the build. The web interface is built with `npm ci` and
`npm run build` and embedded in the binary.

The build context is an allowlist, in `.dockerignore`: only `go.mod`, `go.sum`, `cmd/`, `internal/`, `web/` and two
files of `deploy/` reach the build: the configuration example, `deploy/examples/config.yaml`, and the configuration of
the development group, `deploy/dev/config.yaml`. The tests read both; neither goes into the image. Nothing else of
`deploy/` gets in: not `.env`, `.env.local`, the Compose file or the README. Inside the folders, the names that Git
ignores stay out too: keys, certificates, credentials, `.env` files, databases, backups, logs and build output. The
names of keys, certificates, credentials, databases and backups match in any case (`id_rsa`, `ID_RSA`, `x.key.old`).
Public keys (`id_rsa.pub`) are not left out.

A release build passes the version, the commit and the commit date in UTC, shown by `udns-server version` and in
the image labels. Without them, the version is `dev` and the commit and date are `unknown`:

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --build-arg VERSION=0.0.1 \
  --build-arg COMMIT="$(git rev-parse HEAD)" \
  --build-arg DATE="$(TZ=UTC0 git log -1 --date=format-local:%Y-%m-%dT%H:%M:%SZ --format=%cd)" \
  -t ghcr.io/patrickbrandao/udns-server:0.0.1 .
```

The base images of the build stages are pinned by digest at the top of the `Dockerfile`.

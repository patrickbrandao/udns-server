# Running udns-server with systemd

This directory provides a hardened systemd unit for running `udns-server` directly on a Linux host without root
privileges.

- Binary: `/usr/local/bin/udns-server`
- Configuration and secret files: `/etc/udns/server/`
- Database, master key, logs, ACME state, local backups and admin socket: `/var/lib/udns/server/`
- Service user and group: `udns` (unprivileged, only `CAP_NET_BIND_SERVICE`)

For full deployment options, firewall rules and reverse-proxy setups, see [Installation](../../docs/installation.md).

## 1. Install the binary

Download the release binary (`linux_amd64` or `linux_arm64`) and `SHA256SUMS`, verify the checksum, and install it
owned by `root`:

```sh
sha256sum -c --ignore-missing SHA256SUMS
sudo install -o root -g root -m 0755 udns-server_0.20.0_linux_amd64 /usr/local/bin/udns-server
/usr/local/bin/udns-server version
```

## 2. Create the service user and directories

Create a dedicated system user with no login shell, then create `/etc/udns/server` and `/var/lib/udns/server` with
restrictive permissions:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin udns

sudo install -d -o root -g udns -m 0750 /etc/udns/server
sudo install -d -o udns -g udns -m 0700 /var/lib/udns/server
```

## 3. Configure secrets and `config.yaml`

Copy the annotated configuration template from [deploy/examples/config.yaml](../examples/config.yaml) and keep the
configuration and every secret file readable only by `udns` (`0600`):

```sh
sudo install -o udns -g udns -m 0600 deploy/examples/config.yaml /etc/udns/server/config.yaml
```

Generate the shared group secret (use the same value on every server in the group) and the backup encryption key
(store copies safely outside the server):

```sh
sudo sh -c 'umask 077 && /usr/local/bin/udns-server group secret > /etc/udns/server/group.secret'
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/udns/server/backup.key'
sudo chown udns:udns /etc/udns/server/group.secret /etc/udns/server/backup.key
sudo chmod 0600 /etc/udns/server/group.secret /etc/udns/server/backup.key
```

On the **first server of a new group**, also create a temporary password file for the initial administrator (12 to 128
characters, not a common password, and not containing the user name):

```sh
sudo sh -c 'umask 077 && openssl rand -base64 18 > /etc/udns/server/admin.password'
sudo chown udns:udns /etc/udns/server/admin.password
sudo chmod 0600 /etc/udns/server/admin.password
```

Edit `/etc/udns/server/config.yaml` to set:

- `server.name` (for example `ns1.example.net`)
- HTTPS: either `https.acme.enabled: true`, `https.acme.email`, and `https.acme.accept_terms: true`, or PEM files
  (`https.cert_file` and `https.key_file` readable by `udns`)
- `sync.advertise` with the reachable `ip:2054` address of this server, `sync.group_secret_file: /etc/udns/server/group.secret`,
  and either `sync.new_group: true` (first server only) or `sync.peers` (joining servers)
- `admin.username: admin` and `admin.password_file: /etc/udns/server/admin.password` (first server only; remove after
  the first sign-in)
- `backup.key_file: /etc/udns/server/backup.key`

Restrict TCP port `2054` in the host firewall so only the other servers in the group can connect to it.

## 4. Validate the configuration

Run `config check` as the `udns` user before starting the service so file permissions and all keys are verified:

```sh
sudo -u udns /usr/local/bin/udns-server config check --config /etc/udns/server/config.yaml
```

Fix any errors reported before continuing. Warnings (such as `backup.key is not set: there are no automatic backups`
when `backup.key` is omitted) do not block startup.

## 5. Install and start the systemd unit

```sh
sudo install -o root -g root -m 0644 deploy/systemd/udns-server.service /etc/systemd/system/udns-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now udns-server
```

The unit uses `Type=notify`: `udns-server` sends `READY=1` over `NOTIFY_SOCKET` in pure Go (no `libsystemd`) as soon as
its DNS listeners and initial state are ready, and `STOPPING=1` when graceful shutdown begins.

> **Joining a large group (`TimeoutStartSec`):** When a new server joins an existing group, it starts in the `waiting`
> state (`Waiting=true`) and delays `READY=1` until the initial snapshot copy completes. If your group holds many zones
> or large DNSSEC-signed datasets and the initial sync can exceed systemd's default `TimeoutStartSec` (typically `90s`),
> increase `TimeoutStartSec` with a systemd drop-in (`sudo systemctl edit udns-server`) before starting the joining node:
>
> ```ini
> [Service]
> TimeoutStartSec=10min
> ```

Verify that the service is running and ready:

```sh
sudo systemctl status udns-server
sudo -u udns /usr/local/bin/udns-server healthcheck --config /etc/udns/server/config.yaml
sudo -u udns /usr/local/bin/udns-server status --config /etc/udns/server/config.yaml
journalctl -u udns-server -f
```

## 6. First administrator cleanup

After signing in to the web interface on the first server and changing the temporary administrator password:

1. Remove the `admin:` block (and `sync.new_group: true`) from `/etc/udns/server/config.yaml`.
2. Delete `/etc/udns/server/admin.password`:
   ```sh
   sudo rm -f /etc/udns/server/admin.password
   ```
3. Validate the configuration and restart once (or reload if only reloadable keys changed):
   ```sh
   sudo -u udns /usr/local/bin/udns-server config check --config /etc/udns/server/config.yaml
   sudo systemctl restart udns-server
   ```

## Reloading without restart

Sending `SIGHUP` via systemd reloads all 11 reloadable keys — `log.level`, `http.trusted_proxies`, `dns.proxy_protocol`,
`dns.firewall`, `dns.confine_to_zone`, `dns.report_channel`, `geoip.file` (reloading or disabling the GeoIP MMDB
database), `https.cert_file`/`https.key_file` (when HTTPS, DoT or DoQ is already enabled with PEM files) and
`sync.group_secret`/`sync.group_secret_previous` (when synchronization is already running) — without dropping DNS
queries:

```sh
sudo -u udns /usr/local/bin/udns-server config check --config /etc/udns/server/config.yaml
sudo systemctl reload udns-server
```

## Resource limits and `GOMEMLIMIT`

The unit sets `MemoryMax=256M`, `MemorySwapMax=0`, `TasksMax=256`, and `LimitNOFILE=4096:8192`. On Linux,
`udns-server` reads the cgroup memory limit automatically and sets Go's soft memory limit (`GOMEMLIMIT`) to five
eighths of `MemoryMax` (`160 MiB` for `256M`), unless `GOMEMLIMIT` is explicitly provided in the environment.

If your server hosts many signed zones and needs more memory (see [Performance](../../docs/performance.md)), override
the limit with a systemd drop-in instead of editing the base unit:

```sh
sudo systemctl edit udns-server
```

```ini
[Service]
MemoryMax=1G
```

Then reload systemd and restart the service (`sudo systemctl daemon-reload && sudo systemctl restart udns-server`).

## Zero-downtime rolling upgrades in a group

Upgrade **one server at a time** so the remaining servers keep answering DNS queries without interruption:

1. Verify the new release binary against `SHA256SUMS`.
2. Replace `/usr/local/bin/udns-server` atomically and restart this server:
   ```sh
   sudo install -o root -g root -m 0755 udns-server_0.x.y_linux_amd64 /usr/local/bin/udns-server.new
   sudo mv -f /usr/local/bin/udns-server.new /usr/local/bin/udns-server
   sudo systemctl restart udns-server
   ```
3. Wait until this server is ready and reports `synchronized` with all peers:
   ```sh
   sudo -u udns /usr/local/bin/udns-server healthcheck --config /etc/udns/server/config.yaml
   sudo -u udns /usr/local/bin/udns-server status --config /etc/udns/server/config.yaml
   ```
4. Repeat on the next server in the group. Neighboring minor versions synchronize seamlessly during the rollout
   ([Synchronization](../../docs/sync.md#version-compatibility)).

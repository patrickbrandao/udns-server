# Backup and Restoration

Multi-server synchronization protects against the loss of individual servers, but it does not protect against an accidental deletion that propagates to every server or the simultaneous loss of all servers. `udns-server` creates daily encrypted backups locally and can upload copies to any S3-compatible object store.

## What Is Included and Excluded

Each backup captures a consistent point-in-time snapshot of the database without stopping the server or blocking DNS queries:

- **Included:** all zones, RRsets, DNSSEC keys (including private key material so signed zones keep the exact same DS records after restoration) and DNSSEC state, accounts, permissions, API tokens, TSIG keys, synchronization reserves, and available history.
- **Excluded:** web sessions, HTTP/API access logs, local audit logs, local operational switches (`query_log`, `debug`), local transfer and serial state (`local_secondary_state`, `local_secondary_rrset`, `local_ixfr_diff`, `local_zone_serial`), the server's `master.key`, the synchronization `sync.group_secret`, and the local configuration (`config.yaml` or `UDNS_*` environment variables).

> **Keep secrets and configuration outside the server:** `backup.key`, `sync.group_secret`, and your local server configuration (`config.yaml` / environment variables) are **never** stored inside backup files. Store them separately in a password manager or secret vault. Without `backup.key`, a backup file cannot be verified or restored.

## Encryption and File Format

During export, database secrets (DNSSEC private keys, TSIG secrets, account password hashes, and API token hashes) are decrypted from the server's local `master.key` and protected exclusively by the backup encryption layer. Restoration therefore requires **only the backup file and `backup.key`** — never the old `master.key`.

Each `.udnsbak` file consists of:

1. **Authenticated binary header (AAD):** fixed magic (`UDNSBAK\0`), format version (`1`), SQLite schema version, UTC creation timestamp, 12-byte random nonce, and server name.
2. **Encrypted payload:** gzip-compressed snapshot chunks encrypted and authenticated with **AES-256-GCM** using the 32-byte `backup.key` and the exact header bytes as Additional Authenticated Data (AAD).

Any single-bit modification to either the header or the ciphertext, a wrong key, an unsupported format version, or a schema version newer than the running binary is rejected immediately before anything is written to disk. Backups from older schema versions are accepted and migrated automatically into the current schema.

Both the uncompressed snapshot payload and the encrypted `.udnsbak` file are capped symmetrically at **128 MiB** during creation, verification, and restoration. If a snapshot exceeds either limit during backup creation, creation fails before writing any file, uploading to S3, or rotating previous backups, preserving existing recoverable copies and raising a `backup_failed` warning.

Backup creation, verification, and restoration process snapshot chunks in streaming mode (using ephemeral AES-256-GCM staging files in `<data_dir>/tmp/` that are deleted immediately on completion or on next startup after a crash) so memory usage remains bounded and exports abort as soon as the 128 MiB decompressed limit is exceeded.

## Configuration and Schedule

Configure backups in `config.yaml` or via `UDNS_*` environment variables (see [Configuration](configuration.md)):

```yaml
backup:
  key_file: /run/secrets/udns_backup_key   # 32 bytes (64 hex chars or base64)
  schedule: "03:00"                        # daily start time in UTC
  local:
    keep: 7                                # local copies retained in <data_dir>/backups/
  s3:
    endpoint: https://s3.example.net       # path-style S3-compatible endpoint
    bucket: udns-backups
    prefix: prod                           # stored at <prefix>/<server.name>/<filename>
    region: us-east-1                      # optional; defaults to us-east-1
    access_key_file: /run/secrets/s3_access_key
    secret_key_file: /run/secrets/s3_secret_key
    max_age: 30d                           # S3 retention window
```

- **Key generation:** generate a 32-byte key with `openssl rand -hex 32` (or `udns-server group secret` format: 64 lowercase hexadecimal digits) and store it with `0600` permissions.
- **Without `backup.key`:** automatic backups do not run, and both the logs and `/status` report a `backup_disabled` warning.
- **Daily schedule:** runs once per day at `backup.schedule` (UTC, default `03:00`) plus a cryptographically random jitter of up to 30 minutes so servers in a group do not all upload at the exact same second.
- **Local storage:** written atomically (temporary file, `fsync`, rename, directory `fsync`) without following symbolic links into `<data_dir>/backups/` (`0700` directory, `0600` files). The `backup.local.keep` newest copies (default `7`) are kept and older copies are deleted.
- **S3 storage:** uploads use AWS Signature Version 4 (`AWS4-HMAC-SHA256`) over path-style HTTP/HTTPS requests compatible with MinIO, RustFS, Garage, Ceph RGW, and AWS S3. Objects are stored under `<prefix>/<server.name>/` and rotated automatically once older than `backup.s3.max_age` (default `30d`). If an S3 upload fails, the local backup is kept, a `backup_failed` warning is raised (with the S3 failure detail), metrics are updated (`udns_backup_*`), and the upload is retried with exponential backoff until the next scheduled backup.

## Restoration Procedures

Choose the recovery method that matches the incident:

| Situation | Recovery procedure |
|---|---|
| Mistake in records or recently deleted zone | Restore from the built-in zone history (no backup needed). |
| One server lost while others remain | Install a fresh server with empty data and join the existing group via `sync.peers`. |
| Zone missing from history | Restore the zone into the live group (`backup restore --zone`). |
| All servers lost or database corrupted everywhere | Bootstrap a brand-new group from the backup (`backup restore --new-group`), then join fresh empty servers to it. |

### Restoring a Single Zone (`--zone`)

Extracts the requested zone's metadata and active RRsets from a verified backup file and commits them as a new CLI edit (`source: "cli"`) into the running store. The restored zone propagates automatically across the synchronization group like any normal edit.

### Creating a New Group (`--new-group`)

Validates the entire backup file before modifying the target data directory, then:

1. Refuses to overwrite a directory that already contains database data unless `--force` is explicitly provided (and refuses if a running server holds the directory lock).
2. Creates a clean database with a newly generated `master.key`, a brand-new `ServerID` (avoiding sequence collisions), and an unset `group_id`.
3. Imports all zones, RRsets, DNSSEC keys and state, accounts, permissions, API tokens, TSIG keys, and history.
4. Preserves the exact DNSSEC keys and **identical DS records** for every signed zone, without carrying over old server entries, sessions, or access logs.

## Monitoring

Backup health is exposed via:

- **Logs:** structured service log entries for local backup creation, S3 uploads, retries, and failures (never logging keys or credentials).
- **Status (`/status`):** active warnings for `backup_disabled` and `backup_failed` (with detail indicating whether local backup or S3 upload failed).
- **Metrics (`/metrics`):** `udns_backup_last_success_timestamp_seconds`, `udns_backup_last_size_bytes`, and `udns_backup_failures_total` labeled by `destination="local"` and `destination="s3"` (see [Metrics and health](metrics.md)).

// Package backup implements encrypted local and S3-compatible backups, daily
// scheduling with random jitter, retention rotation, integrity verification,
// and full (--new-group) or single-zone (--zone) restoration (specs/015, D-0037).
//
// Each backup exports a consistent store snapshot with database secrets
// decrypted from master.key and re-encrypted solely under the operator's 32-byte
// backup.key using AES-256-GCM over a gzip-compressed payload, binding the fixed
// binary header (magic, format version, SQLite schema version, timestamp, nonce,
// and server name) as additional authenticated data (AAD). Sessions, access logs,
// the group secret, and local configuration are never included.
package backup

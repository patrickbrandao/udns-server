package backup

import "errors"

var (
	// ErrKeyMissing indicates that no backup.key is configured.
	ErrKeyMissing = errors.New("backup: backup.key is not configured")
	// ErrInvalidKey indicates that the backup key is not 32 bytes.
	ErrInvalidKey = errors.New("backup: key must be exactly 32 bytes")
	// ErrInvalidFormat indicates that a backup file does not have a valid header.
	ErrInvalidFormat = errors.New("backup: invalid backup file format")
	// ErrUnsupportedFormat indicates that the backup file format version is not supported by this binary.
	ErrUnsupportedFormat = errors.New("backup: unsupported backup format version")
	// ErrNewerSchema indicates that the backup was created by a newer schema version than this binary supports.
	ErrNewerSchema = errors.New("backup: schema version is newer than supported by this binary")
	// ErrAuthFailed indicates that AES-256-GCM decryption or authentication failed (wrong key or tampered file).
	ErrAuthFailed = errors.New("backup: authentication failed (wrong key or corrupted file)")
	// ErrCorruptPayload indicates that the decrypted payload could not be decompressed or decoded.
	ErrCorruptPayload = errors.New("backup: corrupted backup payload")
	// ErrPayloadTooLarge indicates that the backup file or decompressed payload exceeds safety limits.
	ErrPayloadTooLarge = errors.New("backup: payload exceeds maximum allowed size")
	// ErrSymlink indicates that a symbolic link was encountered where a regular file or directory is required.
	ErrSymlink = errors.New("backup: symbolic link is not allowed")
	// ErrTargetNotEmpty indicates that the restore target directory already contains database data and force is false.
	ErrTargetNotEmpty = errors.New("backup: target data directory already contains data; pass --force to overwrite")
	// ErrZoneNotFound indicates that the requested zone does not exist in the backup.
	ErrZoneNotFound = errors.New("backup: zone not found in backup")
	// ErrS3NotConfigured indicates that S3 backup settings are not configured.
	ErrS3NotConfigured = errors.New("backup: S3 destination is not configured")
	// ErrS3Request indicates an S3 HTTP request failure.
	ErrS3Request = errors.New("backup: S3 request failed")
)

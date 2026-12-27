-- Move per-RRset synchronized metadata (disabled, comment, expires_at, auto_hints, weights)
-- onto the KindRRset synchronization unit (D-0008, D-0057, specs/007, 008).
-- Empty string means no metadata on this row (or a legacy pre-0008 row); non-empty compact JSON
-- holds the RRsetMeta object (or "{}" when explicitly cleared over a legacy KindZone map).

ALTER TABLE rrset ADD COLUMN meta TEXT NOT NULL DEFAULT '';
ALTER TABLE dropped_rrset ADD COLUMN meta TEXT NOT NULL DEFAULT '';
ALTER TABLE change ADD COLUMN meta TEXT NOT NULL DEFAULT '';
ALTER TABLE change ADD COLUMN previous_meta TEXT NOT NULL DEFAULT '';
ALTER TABLE reserve ADD COLUMN meta TEXT NOT NULL DEFAULT '';

CREATE INDEX rrset_meta ON rrset (zone, view, type) WHERE meta <> '';

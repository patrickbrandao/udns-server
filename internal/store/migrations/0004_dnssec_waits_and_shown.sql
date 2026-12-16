-- Upgrade from schema 3 without shortening any wait in progress:
-- 1. Mark keys whose DS could already have been shown in schema 3 so they count as "may have DS"
--    (SERVFAIL when unsigned, and spare keys kept for their full retention).
--    A key still waiting in wait_zone_ttl (the plan's key, not disabling, without a finished
--    key/<id> wait) is left unmarked so its wait is never shortened.
INSERT OR IGNORE INTO dnssec_wait (zone, view, id, elapsed, total)
SELECT k.zone, k.view, 'shown/' || k.id, 0, 0
FROM item k
LEFT JOIN item p
  ON p.kind = 'dnssec' AND p.zone = k.zone AND p.view = k.view AND p.account = '' AND p.id = 'plan' AND p.value IS NOT NULL
LEFT JOIN dnssec_wait w
  ON w.zone = k.zone AND w.view = k.view AND w.id = 'key/' || k.id
WHERE k.kind = 'dnssec-key' AND k.value IS NOT NULL
  AND (
    (w.id IS NOT NULL AND w.elapsed >= w.total)
    OR (p.value IS NOT NULL AND json_valid(CAST(p.value AS TEXT)) AND COALESCE(json_extract(CAST(p.value AS TEXT), '$.disable'), 0) = 1)
    OR (p.value IS NULL OR NOT json_valid(CAST(p.value AS TEXT)) OR COALESCE(json_extract(CAST(p.value AS TEXT), '$.key'), '') <> k.id)
  );

-- 2. Seed remembered served TTLs (ttl/zone and ttl/soa) from previous RRset changes and dropped
--    RRsets, using only this server's own batch timestamps for decay so a peer with an ahead or
--    behind clock can never shorten local waits.
WITH
me AS (
    SELECT identity FROM server
),
ref AS (
    SELECT COALESCE(MAX(time), 0) AS now_ms
    FROM batch
    WHERE origin = (SELECT identity FROM me)
),
old_sets AS (
    SELECT c.zone, c.view, hex(substr(c.previous, 1, 4)) AS h,
        CASE WHEN b.origin = (SELECT identity FROM me) THEN b.time ELSE (SELECT now_ms FROM ref) END AS changed_ms
    FROM change c
    JOIN batch b ON b.version = c.version
    WHERE c.kind = 'rrset' AND c.previous IS NOT NULL AND length(c.previous) >= 4
    UNION ALL
    SELECT d.zone, d.view, hex(substr(d.value, 1, 4)) AS h,
        CASE WHEN b.origin = (SELECT identity FROM me) THEN b.time ELSE (SELECT now_ms FROM ref) END AS changed_ms
    FROM dropped_rrset d
    JOIN batch b ON b.version = d.dropped
    WHERE length(d.value) >= 4
),
remaining AS (
    SELECT
        zone,
        view,
        (
            (instr('0123456789ABCDEF', substr(h, 1, 1)) - 1) * 268435456 +
            (instr('0123456789ABCDEF', substr(h, 2, 1)) - 1) * 16777216 +
            (instr('0123456789ABCDEF', substr(h, 3, 1)) - 1) * 1048576 +
            (instr('0123456789ABCDEF', substr(h, 4, 1)) - 1) * 65536 +
            (instr('0123456789ABCDEF', substr(h, 5, 1)) - 1) * 4096 +
            (instr('0123456789ABCDEF', substr(h, 6, 1)) - 1) * 256 +
            (instr('0123456789ABCDEF', substr(h, 7, 1)) - 1) * 16 +
            (instr('0123456789ABCDEF', substr(h, 8, 1)) - 1)
        ) - max(0, ((SELECT now_ms FROM ref) - changed_ms) / 1000) AS left_s
    FROM old_sets
)
INSERT OR IGNORE INTO dnssec_wait (zone, view, id, elapsed, total)
SELECT zone, view, 'ttl/zone', 0, MAX(left_s) * 1000
FROM remaining
WHERE left_s > 0
GROUP BY zone, view;

WITH
me AS (
    SELECT identity FROM server
),
ref AS (
    SELECT COALESCE(MAX(time), 0) AS now_ms
    FROM batch
    WHERE origin = (SELECT identity FROM me)
),
old_soa AS (
    SELECT c.zone, c.view, hex(substr(c.previous, 1, 4)) AS h,
        CASE WHEN b.origin = (SELECT identity FROM me) THEN b.time ELSE (SELECT now_ms FROM ref) END AS changed_ms
    FROM change c
    JOIN batch b ON b.version = c.version
    WHERE c.kind = 'rrset' AND c.type = 6 AND c.previous IS NOT NULL AND length(c.previous) >= 4
    UNION ALL
    SELECT d.zone, d.view, hex(substr(d.value, 1, 4)) AS h,
        CASE WHEN b.origin = (SELECT identity FROM me) THEN b.time ELSE (SELECT now_ms FROM ref) END AS changed_ms
    FROM dropped_rrset d
    JOIN batch b ON b.version = d.dropped
    WHERE d.type = 6 AND length(d.value) >= 4
),
remaining AS (
    SELECT
        zone,
        view,
        (
            (instr('0123456789ABCDEF', substr(h, 1, 1)) - 1) * 268435456 +
            (instr('0123456789ABCDEF', substr(h, 2, 1)) - 1) * 16777216 +
            (instr('0123456789ABCDEF', substr(h, 3, 1)) - 1) * 1048576 +
            (instr('0123456789ABCDEF', substr(h, 4, 1)) - 1) * 65536 +
            (instr('0123456789ABCDEF', substr(h, 5, 1)) - 1) * 4096 +
            (instr('0123456789ABCDEF', substr(h, 6, 1)) - 1) * 256 +
            (instr('0123456789ABCDEF', substr(h, 7, 1)) - 1) * 16 +
            (instr('0123456789ABCDEF', substr(h, 8, 1)) - 1)
        ) - max(0, ((SELECT now_ms FROM ref) - changed_ms) / 1000) AS left_s
    FROM old_soa
)
INSERT OR IGNORE INTO dnssec_wait (zone, view, id, elapsed, total)
SELECT zone, view, 'ttl/soa', 0, MAX(left_s) * 1000
FROM remaining
WHERE left_s > 0
GROUP BY zone, view;

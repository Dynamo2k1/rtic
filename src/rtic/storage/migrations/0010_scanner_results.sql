-- rtic:foreign-keys-off
-- Results reported by scanners, kept apart from findings (ADR-0016). A result is what a tool says;
-- a finding is what a person concluded. Rebuilds use SQLite's 12-step procedure (ADR-0011).

-- 1. scanner_result: one row per rule, matcher and place. The recipe names the exact rule used to
--    decide that two rows are the same result, and the fields let a person check it.
CREATE TABLE scanner_result (
    id                 TEXT PRIMARY KEY CHECK (id LIKE 'res\_%' ESCAPE '\'),
    engagement_id      TEXT NOT NULL REFERENCES engagement(id),
    adapter            TEXT NOT NULL,
    tool               TEXT NOT NULL CHECK (length(tool) BETWEEN 1 AND 100),
    rule_id            TEXT NOT NULL CHECK (length(rule_id) BETWEEN 1 AND 300),
    matcher            TEXT NOT NULL DEFAULT '',
    title              TEXT NOT NULL CHECK (length(title) > 0),
    severity           TEXT CHECK (severity IS NULL OR
                                   severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    cvss_vector        TEXT CHECK (cvss_vector IS NULL OR cvss_vector GLOB 'CVSS:[34].[01]/*'),
    cwe_id             TEXT CHECK (cwe_id IS NULL OR (cwe_id GLOB 'CWE-[1-9]*'
                                   AND substr(cwe_id, 5) NOT GLOB '*[^0-9]*')),
    cve_ids            TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cve_ids)),
    description        TEXT NOT NULL DEFAULT '',
    remediation        TEXT NOT NULL DEFAULT '',
    target             TEXT NOT NULL,              -- normalized, without query values
    asset_id           TEXT NOT NULL,
    interface_id       TEXT,
    operation_id       TEXT,
    recipe             TEXT NOT NULL,              -- e.g. nuclei/1
    fingerprint        TEXT NOT NULL CHECK (length(fingerprint) = 64),
    fingerprint_fields TEXT NOT NULL CHECK (json_valid(fingerprint_fields)),
    status             TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'dismissed', 'promoted')),
    reason             TEXT NOT NULL DEFAULT '',
    decided_at         TEXT,
    decided_by         TEXT REFERENCES actor(id),
    decided_batch      TEXT,                       -- the last import known when it was decided
    first_seen_batch   TEXT NOT NULL,
    last_seen_batch    TEXT NOT NULL,
    first_seen_at      TEXT NOT NULL,
    last_seen_at       TEXT NOT NULL,
    row_version        INTEGER NOT NULL DEFAULT 1,
    UNIQUE (engagement_id, recipe, fingerprint),
    UNIQUE (engagement_id, id),
    CHECK ((status = 'new') = (decided_by IS NULL)),
    CHECK (status != 'dismissed' OR length(trim(reason)) > 0),
    FOREIGN KEY (engagement_id, asset_id) REFERENCES asset(engagement_id, id),
    FOREIGN KEY (engagement_id, interface_id) REFERENCES interface(engagement_id, id),
    FOREIGN KEY (engagement_id, operation_id) REFERENCES operation(engagement_id, id),
    FOREIGN KEY (engagement_id, first_seen_batch) REFERENCES import_batch(engagement_id, id),
    FOREIGN KEY (engagement_id, last_seen_batch) REFERENCES import_batch(engagement_id, id)
) STRICT;
CREATE INDEX scanner_result_by_status ON scanner_result(engagement_id, status);

-- 2. scanner_sighting: every row of every import that reported the result. Never updated.
CREATE TABLE scanner_sighting (
    engagement_id     TEXT NOT NULL,
    result_id         TEXT NOT NULL,
    import_batch_id   TEXT NOT NULL,
    source_record_id  TEXT NOT NULL PRIMARY KEY,
    severity          TEXT,
    FOREIGN KEY (engagement_id, result_id) REFERENCES scanner_result(engagement_id, id),
    FOREIGN KEY (engagement_id, import_batch_id) REFERENCES import_batch(engagement_id, id),
    FOREIGN KEY (engagement_id, source_record_id) REFERENCES source_record(engagement_id, id)
) STRICT;
CREATE INDEX scanner_sighting_by_result ON scanner_sighting(result_id);

-- 3. finding_link: a finding can name the scanner results it came from.
CREATE TABLE finding_link_new (
    engagement_id  TEXT NOT NULL,
    finding_id     TEXT NOT NULL,
    link_type      TEXT NOT NULL CHECK (link_type IN ('derived_from_attempt', 'supporting_evidence',
                                                      'contradicting_evidence', 'scanner_result')),
    target_id      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES actor(id),
    PRIMARY KEY (finding_id, link_type, target_id),
    FOREIGN KEY (engagement_id, finding_id) REFERENCES finding(engagement_id, id)
) STRICT;
INSERT INTO finding_link_new SELECT engagement_id, finding_id, link_type, target_id, created_at,
    created_by FROM finding_link;
DROP TABLE finding_link;
ALTER TABLE finding_link_new RENAME TO finding_link;

-- 4. evidence_artifact: scanner results are their own evidence kind.
CREATE TABLE evidence_artifact_new (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'evd\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    import_batch_id   TEXT NOT NULL,
    source_record_id  TEXT NOT NULL,
    kind              TEXT NOT NULL
                      CHECK (kind IN ('http_exchange', 'inventory_row', 'api_definition',
                                      'service_scan', 'directory_object', 'cloud_check',
                                      'scanner_result')),
    media_type        TEXT NOT NULL,
    original_sha256   TEXT NOT NULL CHECK (length(original_sha256) = 64),
    original_size     INTEGER NOT NULL,
    derived_sha256    TEXT NOT NULL CHECK (length(derived_sha256) = 64),
    derived_size      INTEGER NOT NULL,
    retention_class   TEXT NOT NULL CHECK (retention_class IN ('redacted_derived')),
    raw_retained      INTEGER NOT NULL DEFAULT 0 CHECK (raw_retained = 0),
    truncated         INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    redaction_policy  TEXT NOT NULL,
    content           TEXT NOT NULL,
    created_at        TEXT NOT NULL,
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, import_batch_id) REFERENCES import_batch(engagement_id, id),
    FOREIGN KEY (engagement_id, source_record_id) REFERENCES source_record(engagement_id, id)
) STRICT;
INSERT INTO evidence_artifact_new SELECT id, engagement_id, import_batch_id, source_record_id,
    kind, media_type, original_sha256, original_size, derived_sha256, derived_size,
    retention_class, raw_retained, truncated, redaction_policy, content, created_at
    FROM evidence_artifact;
DROP TABLE evidence_artifact;
ALTER TABLE evidence_artifact_new RENAME TO evidence_artifact;
CREATE TRIGGER evidence_artifact_immutable BEFORE UPDATE ON evidence_artifact
BEGIN
    SELECT RAISE(ABORT, 'evidence artifacts are immutable; supersede instead');
END;

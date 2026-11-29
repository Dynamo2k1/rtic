-- rtic:foreign-keys-off
-- API definitions (OpenAPI) and Burp exports. SQLite cannot change a CHECK constraint in place, so
-- parameter and evidence_artifact are rebuilt with the documented 12-step procedure
-- (https://www.sqlite.org/lang_altertable.html#otheralter). The runner turns foreign keys off for
-- this migration only and runs PRAGMA foreign_key_check before committing.

-- Declared (OpenAPI) operations are counted apart from observed traffic, so a definition never
-- inflates observation counts and "declared but never observed" stays visible.
ALTER TABLE operation ADD COLUMN declared_count INTEGER NOT NULL DEFAULT 0
    CHECK (declared_count >= 0);

CREATE TABLE parameter_new (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'prm\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    operation_id      TEXT NOT NULL,
    location          TEXT NOT NULL
                      CHECK (location IN ('query', 'header', 'cookie', 'path', 'body_json',
                                          'body_form', 'graphql_variable')),
    name              TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 512),
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    UNIQUE (operation_id, location, name),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, operation_id) REFERENCES operation(engagement_id, id)
) STRICT;
INSERT INTO parameter_new SELECT id, engagement_id, operation_id, location, name,
    first_seen_batch, last_seen_batch FROM parameter;
DROP TABLE parameter;
ALTER TABLE parameter_new RENAME TO parameter;

CREATE TABLE evidence_artifact_new (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'evd\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    import_batch_id   TEXT NOT NULL,
    source_record_id  TEXT NOT NULL,
    -- api_definition: an operation as declared in an API definition, not observed traffic.
    kind              TEXT NOT NULL
                      CHECK (kind IN ('http_exchange', 'inventory_row', 'api_definition')),
    media_type        TEXT NOT NULL,
    original_sha256   TEXT NOT NULL CHECK (length(original_sha256) = 64),
    original_size     INTEGER NOT NULL,
    derived_sha256    TEXT NOT NULL CHECK (length(derived_sha256) = 64),
    derived_size      INTEGER NOT NULL,
    retention_class   TEXT NOT NULL CHECK (retention_class IN ('redacted_derived')),
    -- Raw retention stays impossible until encrypted blob storage exists (ADR-0006).
    raw_retained      INTEGER NOT NULL DEFAULT 0 CHECK (raw_retained = 0),
    truncated         INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0, 1)),
    redaction_policy  TEXT NOT NULL,
    content           TEXT NOT NULL,              -- redacted, inert JSON; never rendered as HTML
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

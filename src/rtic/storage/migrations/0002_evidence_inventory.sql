-- 0002_evidence_inventory: import batches, source records, redacted evidence, web inventory,
-- typed relationships, and a rebuildable FTS index over redacted text only.
-- Every child row carries engagement_id in a composite foreign key (no cross-engagement links).

CREATE TABLE import_batch (
    id                   TEXT PRIMARY KEY CHECK (id LIKE 'imp\_%' ESCAPE '\'),
    engagement_id        TEXT NOT NULL REFERENCES engagement(id),
    adapter              TEXT NOT NULL,
    adapter_version      TEXT NOT NULL,
    source_name          TEXT NOT NULL,           -- basename only, never a full local path
    source_sha256        TEXT NOT NULL CHECK (length(source_sha256) = 64),
    source_size          INTEGER NOT NULL CHECK (source_size >= 0),
    idempotency_key      TEXT NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    scope_version_id     TEXT NOT NULL,
    redaction_policy     TEXT NOT NULL,
    out_of_scope_policy  TEXT NOT NULL CHECK (out_of_scope_policy IN ('quarantine', 'drop')),
    summary              TEXT NOT NULL CHECK (json_valid(summary)),
    created_at           TEXT NOT NULL,
    created_by           TEXT NOT NULL REFERENCES actor(id),
    UNIQUE (engagement_id, idempotency_key),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, scope_version_id) REFERENCES scope_version(engagement_id, id)
) STRICT;

CREATE TABLE source_record (
    id               TEXT PRIMARY KEY CHECK (id LIKE 'src\_%' ESCAPE '\'),
    engagement_id    TEXT NOT NULL,
    import_batch_id  TEXT NOT NULL,
    source_index     INTEGER NOT NULL CHECK (source_index >= 0),
    source_key       TEXT NOT NULL,
    original_sha256  TEXT NOT NULL CHECK (length(original_sha256) = 64),
    observed_at      TEXT,
    target           TEXT,                        -- normalized scheme://host:port (no path/query)
    scope_decision   TEXT NOT NULL
                     CHECK (scope_decision IN ('allow', 'deny', 'needs_review', 'unparseable')),
    scope_rule_ids   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(scope_rule_ids)),
    status           TEXT NOT NULL CHECK (status IN ('accepted', 'quarantined', 'rejected')),
    reason           TEXT NOT NULL DEFAULT '',
    UNIQUE (import_batch_id, source_index),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, import_batch_id) REFERENCES import_batch(engagement_id, id)
) STRICT;
CREATE INDEX source_record_by_status ON source_record(engagement_id, status);

CREATE TABLE evidence_artifact (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'evd\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    import_batch_id   TEXT NOT NULL,
    source_record_id  TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('http_exchange', 'inventory_row')),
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

CREATE TRIGGER evidence_artifact_immutable BEFORE UPDATE ON evidence_artifact
BEGIN
    SELECT RAISE(ABORT, 'evidence artifacts are immutable; supersede instead');
END;

CREATE TABLE asset (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'ast\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL REFERENCES engagement(id),
    kind              TEXT NOT NULL CHECK (kind IN ('host')),
    identity_key      TEXT NOT NULL,              -- normalized hostname or IP literal
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    first_seen_at     TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,
    UNIQUE (engagement_id, kind, identity_key),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, first_seen_batch) REFERENCES import_batch(engagement_id, id),
    FOREIGN KEY (engagement_id, last_seen_batch) REFERENCES import_batch(engagement_id, id)
) STRICT;

CREATE TABLE interface (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'ifc\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    asset_id          TEXT NOT NULL,
    kind              TEXT NOT NULL CHECK (kind IN ('web_origin')),
    scheme            TEXT NOT NULL,
    port              INTEGER CHECK (port IS NULL OR port BETWEEN 1 AND 65535),
    identity_key      TEXT NOT NULL,              -- scheme://host:port
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    first_seen_at     TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,
    UNIQUE (engagement_id, identity_key),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, asset_id) REFERENCES asset(engagement_id, id)
) STRICT;

CREATE TABLE operation (
    id                      TEXT PRIMARY KEY CHECK (id LIKE 'opr\_%' ESCAPE '\'),
    engagement_id           TEXT NOT NULL,
    interface_id            TEXT NOT NULL,
    protocol                TEXT NOT NULL CHECK (protocol IN ('http', 'graphql')),
    method                  TEXT NOT NULL,
    path                    TEXT NOT NULL,        -- exact normalized path; no automatic templating
    graphql_operation_type  TEXT CHECK (graphql_operation_type IS NULL OR
                                        graphql_operation_type IN ('query', 'mutation', 'subscription')),
    graphql_operation_name  TEXT,                 -- NULL = unknown; never invented
    identity_key            TEXT NOT NULL,
    scope_decision          TEXT NOT NULL CHECK (scope_decision IN ('allow', 'needs_review')),
    scope_version_id        TEXT NOT NULL,
    observation_count       INTEGER NOT NULL DEFAULT 0,
    first_seen_batch        TEXT NOT NULL,
    last_seen_batch         TEXT NOT NULL,
    first_seen_at           TEXT NOT NULL,
    last_seen_at            TEXT NOT NULL,
    UNIQUE (engagement_id, identity_key),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, interface_id) REFERENCES interface(engagement_id, id),
    FOREIGN KEY (engagement_id, scope_version_id) REFERENCES scope_version(engagement_id, id)
) STRICT;
CREATE INDEX operation_by_interface ON operation(interface_id, path, method);

CREATE TABLE operation_alias (
    engagement_id  TEXT NOT NULL,
    operation_id   TEXT NOT NULL,
    raw_path       TEXT NOT NULL,                 -- as observed (redacted)
    first_seen_at  TEXT NOT NULL,
    PRIMARY KEY (operation_id, raw_path),
    FOREIGN KEY (engagement_id, operation_id) REFERENCES operation(engagement_id, id)
) STRICT;

CREATE TABLE parameter (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'prm\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    operation_id      TEXT NOT NULL,
    location          TEXT NOT NULL
                      CHECK (location IN ('query', 'header', 'cookie', 'body_json', 'body_form',
                                          'graphql_variable')),
    name              TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 512),
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    UNIQUE (operation_id, location, name),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, operation_id) REFERENCES operation(engagement_id, id)
) STRICT;

-- Which source records support which inventory/evidence records (provenance, many-to-many).
CREATE TABLE record_subject (
    engagement_id     TEXT NOT NULL,
    source_record_id  TEXT NOT NULL,
    subject_type      TEXT NOT NULL
                      CHECK (subject_type IN ('asset', 'interface', 'operation', 'parameter',
                                              'evidence')),
    subject_id        TEXT NOT NULL,
    PRIMARY KEY (source_record_id, subject_type, subject_id),
    FOREIGN KEY (engagement_id, source_record_id) REFERENCES source_record(engagement_id, id)
) STRICT;
CREATE INDEX record_subject_by_subject ON record_subject(subject_type, subject_id);

CREATE TABLE relationship (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'rel\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL REFERENCES engagement(id),
    src_type          TEXT NOT NULL,
    src_id            TEXT NOT NULL,
    rel_type          TEXT NOT NULL
                      CHECK (rel_type IN ('exposes', 'contains', 'has_parameter', 'redirects_to',
                                          'supported_by')),
    dst_type          TEXT NOT NULL,
    dst_id            TEXT NOT NULL,
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    UNIQUE (engagement_id, src_id, rel_type, dst_id),
    FOREIGN KEY (engagement_id, first_seen_batch) REFERENCES import_batch(engagement_id, id)
) STRICT;
CREATE INDEX relationship_by_dst ON relationship(engagement_id, dst_id);

-- Full-text search over REDACTED text only. Rebuildable from canonical tables.
CREATE VIRTUAL TABLE search_index USING fts5(
    engagement_id UNINDEXED,
    subject_type UNINDEXED,
    subject_id UNINDEXED,
    text,
    tokenize = 'unicode61 remove_diacritics 2'
);

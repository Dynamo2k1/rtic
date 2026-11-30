-- rtic:foreign-keys-off
-- Directory objects (Active Directory) and cloud resources as 'entity' subjects (ADR-0014).
-- Rebuilds use SQLite's 12-step procedure (ADR-0011); the runner checks foreign keys before commit.

-- 1. asset: an Active Directory domain or a cloud account is an asset next to hosts.
CREATE TABLE asset_new (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'ast\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL REFERENCES engagement(id),
    kind              TEXT NOT NULL CHECK (kind IN ('host', 'ad_domain', 'cloud_account')),
    identity_key      TEXT NOT NULL,              -- host: name or IP; ad_domain: DNS name;
                                                  -- cloud_account: provider:account
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    first_seen_at     TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,
    UNIQUE (engagement_id, kind, identity_key),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, first_seen_batch) REFERENCES import_batch(engagement_id, id),
    FOREIGN KEY (engagement_id, last_seen_batch) REFERENCES import_batch(engagement_id, id)
) STRICT;
INSERT INTO asset_new SELECT id, engagement_id, kind, identity_key, first_seen_batch,
    last_seen_batch, first_seen_at, last_seen_at FROM asset;
DROP TABLE asset;
ALTER TABLE asset_new RENAME TO asset;

-- 2. entity: a directory object or cloud resource reported by a collector. Facts used by control
--    applicability live in 'attributes' (JSON object; booleans or null = not reported).
CREATE TABLE entity (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'ent\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    asset_id          TEXT NOT NULL,              -- the asset scope is decided on
    kind              TEXT NOT NULL CHECK (kind IN ('directory_object', 'cloud_resource')),
    object_type       TEXT NOT NULL CHECK (length(object_type) BETWEEN 1 AND 100),
    identity_key      TEXT NOT NULL,              -- ad:<domain>/<object id>; cloud: <account>/<uid>
    name              TEXT NOT NULL,
    attributes        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(attributes)),
    first_seen_batch  TEXT NOT NULL,
    last_seen_batch   TEXT NOT NULL,
    first_seen_at     TEXT NOT NULL,
    last_seen_at      TEXT NOT NULL,
    observation_count INTEGER NOT NULL DEFAULT 0,
    UNIQUE (engagement_id, identity_key),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, asset_id) REFERENCES asset(engagement_id, id),
    FOREIGN KEY (engagement_id, first_seen_batch) REFERENCES import_batch(engagement_id, id),
    FOREIGN KEY (engagement_id, last_seen_batch) REFERENCES import_batch(engagement_id, id)
) STRICT;
CREATE INDEX entity_by_asset ON entity(engagement_id, asset_id);

-- 3. record_subject: source records can describe entities.
CREATE TABLE record_subject_new (
    engagement_id     TEXT NOT NULL,
    source_record_id  TEXT NOT NULL,
    subject_type      TEXT NOT NULL
                      CHECK (subject_type IN ('asset', 'interface', 'operation', 'parameter',
                                              'evidence', 'entity')),
    subject_id        TEXT NOT NULL,
    PRIMARY KEY (source_record_id, subject_type, subject_id),
    FOREIGN KEY (engagement_id, source_record_id) REFERENCES source_record(engagement_id, id)
) STRICT;
INSERT INTO record_subject_new SELECT engagement_id, source_record_id, subject_type, subject_id
    FROM record_subject;
DROP TABLE record_subject;
ALTER TABLE record_subject_new RENAME TO record_subject;
CREATE INDEX record_subject_by_subject ON record_subject(subject_type, subject_id);

-- 4. control_template: controls may target operations, interfaces or entities.
CREATE TABLE control_template_new (
    id                 TEXT PRIMARY KEY CHECK (id LIKE 'ctl\_%' ESCAPE '\'),
    pack_row_id        TEXT NOT NULL REFERENCES control_pack(id),
    control_id         TEXT NOT NULL,
    title              TEXT NOT NULL,
    objective          TEXT NOT NULL,
    subject_type       TEXT NOT NULL CHECK (subject_type IN ('operation', 'interface', 'entity')),
    expected_evidence  TEXT NOT NULL CHECK (json_valid(expected_evidence)),
    refs               TEXT NOT NULL CHECK (json_valid(refs)),
    applicability      TEXT NOT NULL CHECK (json_valid(applicability)),
    UNIQUE (pack_row_id, control_id)
) STRICT;
INSERT INTO control_template_new SELECT id, pack_row_id, control_id, title, objective, subject_type,
    expected_evidence, refs, applicability FROM control_template;
DROP TABLE control_template;
ALTER TABLE control_template_new RENAME TO control_template;

-- 5. assessment_obligation: entity subjects; triggers enforce existence and engagement.
CREATE TABLE assessment_obligation_new (
    id                      TEXT PRIMARY KEY CHECK (id LIKE 'obl\_%' ESCAPE '\'),
    engagement_id           TEXT NOT NULL,
    template_id             TEXT NOT NULL REFERENCES control_template(id),
    subject_type            TEXT NOT NULL CHECK (subject_type IN ('operation', 'interface', 'entity')),
    subject_id              TEXT NOT NULL,
    context_id              TEXT NOT NULL,
    applicability           TEXT NOT NULL DEFAULT 'unknown'
                            CHECK (applicability IN ('unknown', 'applicable', 'not_applicable')),
    applicability_source    TEXT NOT NULL DEFAULT 'template'
                            CHECK (applicability_source IN ('template', 'human')),
    applicability_rationale TEXT NOT NULL DEFAULT '',
    execution               TEXT NOT NULL DEFAULT 'not_assessed'
                            CHECK (execution IN ('not_assessed', 'planned', 'in_progress', 'blocked',
                                                 'completed', 'cancelled')),
    outcome                 TEXT NOT NULL DEFAULT 'unset'
                            CHECK (outcome IN ('unset', 'no_issue_observed', 'issue_observed',
                                               'inconclusive')),
    review                  TEXT NOT NULL DEFAULT 'unreviewed'
                            CHECK (review IN ('unreviewed', 'in_review', 'accepted', 'disputed',
                                              'rejected')),
    freshness               TEXT NOT NULL DEFAULT 'current'
                            CHECK (freshness IN ('current', 'stale', 'needs_retest', 'retested')),
    deciding_attempt_id     TEXT,
    owner                   TEXT NOT NULL DEFAULT '',
    priority                INTEGER NOT NULL DEFAULT 3 CHECK (priority BETWEEN 1 AND 5),
    due_date                TEXT,
    blocker                 TEXT NOT NULL DEFAULT '',
    next_review_at          TEXT,
    na_reason               TEXT NOT NULL DEFAULT '',
    scope_version_id        TEXT NOT NULL,
    created_at              TEXT NOT NULL,
    created_by              TEXT NOT NULL REFERENCES actor(id),
    updated_at              TEXT NOT NULL,
    row_version             INTEGER NOT NULL DEFAULT 1,
    subject_version_id      TEXT REFERENCES subject_version(id),
    CHECK (subject_id LIKE (CASE subject_type WHEN 'operation' THEN 'opr\_%' WHEN 'interface' THEN 'ifc\_%'
          ELSE 'ent\_%' END) ESCAPE '\'),
    UNIQUE (engagement_id, template_id, subject_id, context_id),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, context_id) REFERENCES assessment_context(engagement_id, id),
    FOREIGN KEY (engagement_id, scope_version_id) REFERENCES scope_version(engagement_id, id),
    CHECK (execution != 'blocked' OR length(trim(blocker)) > 0),
    CHECK (applicability != 'not_applicable' OR length(trim(na_reason)) > 0),
    CHECK (outcome = 'unset' OR deciding_attempt_id IS NOT NULL),
    CHECK (execution != 'completed' OR outcome != 'unset'),
    CHECK (review = 'unreviewed' OR execution = 'completed' OR applicability = 'not_applicable')
) STRICT;
INSERT INTO assessment_obligation_new SELECT id, engagement_id, template_id, subject_type,
    subject_id, context_id, applicability, applicability_source, applicability_rationale, execution,
    outcome, review, freshness, deciding_attempt_id, owner, priority, due_date, blocker,
    next_review_at, na_reason, scope_version_id, created_at, created_by, updated_at, row_version,
    subject_version_id FROM assessment_obligation;
DROP TABLE assessment_obligation;
ALTER TABLE assessment_obligation_new RENAME TO assessment_obligation;
CREATE INDEX obligation_by_state ON assessment_obligation(engagement_id, applicability, execution);
CREATE INDEX obligation_by_subject ON assessment_obligation(subject_id);

CREATE TRIGGER obligation_subject_exists_insert BEFORE INSERT ON assessment_obligation
WHEN (NEW.subject_type = 'operation' AND NOT EXISTS (
        SELECT 1 FROM operation WHERE id = NEW.subject_id AND engagement_id = NEW.engagement_id))
  OR (NEW.subject_type = 'interface' AND NOT EXISTS (
        SELECT 1 FROM interface WHERE id = NEW.subject_id AND engagement_id = NEW.engagement_id))
  OR (NEW.subject_type = 'entity' AND NOT EXISTS (
        SELECT 1 FROM entity WHERE id = NEW.subject_id AND engagement_id = NEW.engagement_id))
BEGIN
    SELECT RAISE(ABORT, 'obligation subject not found in this engagement');
END;

CREATE TRIGGER obligation_subject_fixed BEFORE UPDATE OF subject_type, subject_id, engagement_id
ON assessment_obligation
WHEN NEW.subject_type IS NOT OLD.subject_type OR NEW.subject_id IS NOT OLD.subject_id
  OR NEW.engagement_id IS NOT OLD.engagement_id
BEGIN
    SELECT RAISE(ABORT, 'obligation subject is immutable');
END;

-- 6. subject_version: entities are versioned.
CREATE TABLE subject_version_new (
    id               TEXT PRIMARY KEY CHECK (id LIKE 'ver\_%' ESCAPE '\'),
    engagement_id    TEXT NOT NULL,
    subject_type     TEXT NOT NULL CHECK (subject_type IN ('asset', 'operation', 'interface', 'entity')),
    subject_id       TEXT NOT NULL,
    version_no       INTEGER NOT NULL CHECK (version_no >= 1),
    import_batch_id  TEXT NOT NULL,
    observed         TEXT NOT NULL CHECK (json_valid(observed)),
    observed_sha256  TEXT NOT NULL CHECK (length(observed_sha256) = 64),
    changes          TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(changes)),
    material         INTEGER NOT NULL DEFAULT 0 CHECK (material IN (0, 1)),
    material_reasons TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(material_reasons)),
    created_at       TEXT NOT NULL,
    UNIQUE (subject_id, version_no),
    UNIQUE (subject_id, import_batch_id),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, import_batch_id) REFERENCES import_batch(engagement_id, id)
) STRICT;
INSERT INTO subject_version_new SELECT id, engagement_id, subject_type, subject_id, version_no,
    import_batch_id, observed, observed_sha256, changes, material, material_reasons, created_at
    FROM subject_version;
DROP TABLE subject_version;
ALTER TABLE subject_version_new RENAME TO subject_version;
CREATE INDEX subject_version_by_batch ON subject_version(engagement_id, import_batch_id);
CREATE TRIGGER subject_version_immutable BEFORE UPDATE ON subject_version
BEGIN
    SELECT RAISE(ABORT, 'subject versions are immutable');
END;

-- 7. evidence_artifact: directory objects and cloud checks are their own evidence kinds.
CREATE TABLE evidence_artifact_new (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'evd\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    import_batch_id   TEXT NOT NULL,
    source_record_id  TEXT NOT NULL,
    kind              TEXT NOT NULL
                      CHECK (kind IN ('http_exchange', 'inventory_row', 'api_definition',
                                      'service_scan', 'directory_object', 'cloud_check')),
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

-- 0005_history: observed-state versions of inventory subjects, change records that explain why a
-- conclusion became stale (and how a human triaged it), and review-task leases.

-- One row per distinct observed state of an asset or operation. A new row is written only when an
-- import observes a state that differs from the subject's previous version.
CREATE TABLE subject_version (
    id               TEXT PRIMARY KEY CHECK (id LIKE 'ver\_%' ESCAPE '\'),
    engagement_id    TEXT NOT NULL,
    subject_type     TEXT NOT NULL CHECK (subject_type IN ('asset', 'operation')),
    subject_id       TEXT NOT NULL,
    version_no       INTEGER NOT NULL CHECK (version_no >= 1),
    import_batch_id  TEXT NOT NULL,
    observed         TEXT NOT NULL CHECK (json_valid(observed)),   -- state seen in this batch
    observed_sha256  TEXT NOT NULL CHECK (length(observed_sha256) = 64),
    changes          TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(changes)),  -- vs. all prior
    material         INTEGER NOT NULL DEFAULT 0 CHECK (material IN (0, 1)),
    material_reasons TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(material_reasons)),
    created_at       TEXT NOT NULL,
    UNIQUE (subject_id, version_no),
    UNIQUE (subject_id, import_batch_id),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, import_batch_id) REFERENCES import_batch(engagement_id, id)
) STRICT;
CREATE INDEX subject_version_by_batch ON subject_version(engagement_id, import_batch_id);

CREATE TRIGGER subject_version_immutable BEFORE UPDATE ON subject_version
BEGIN
    SELECT RAISE(ABORT, 'subject versions are immutable');
END;

-- Which observed version a conclusion was based on.
ALTER TABLE assessment_obligation ADD COLUMN subject_version_id TEXT REFERENCES subject_version(id);
ALTER TABLE attempt ADD COLUMN subject_version_id TEXT REFERENCES subject_version(id);

-- Why an obligation became stale, and what a human decided about it. The cause columns are
-- immutable; only the triage fields change, and every change is audited.
CREATE TABLE change_record (
    id                  TEXT PRIMARY KEY CHECK (id LIKE 'chg\_%' ESCAPE '\'),
    engagement_id       TEXT NOT NULL,
    obligation_id       TEXT NOT NULL,
    cause_type          TEXT NOT NULL CHECK (cause_type IN ('subject_version', 'scope_version')),
    cause_id            TEXT NOT NULL,
    import_batch_id     TEXT,
    from_version_id     TEXT,
    reason              TEXT NOT NULL CHECK (length(trim(reason)) > 0),
    freshness_before    TEXT NOT NULL
                        CHECK (freshness_before IN ('current', 'stale', 'needs_retest', 'retested')),
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open', 'confirmed', 'dismissed', 'resolved')),
    detected_at         TEXT NOT NULL,
    detected_by         TEXT NOT NULL REFERENCES actor(id),
    decided_at          TEXT,
    decided_by          TEXT REFERENCES actor(id),
    decision_note       TEXT NOT NULL DEFAULT '',
    resolved_by_attempt TEXT,
    row_version         INTEGER NOT NULL DEFAULT 1,
    UNIQUE (obligation_id, cause_type, cause_id),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, obligation_id) REFERENCES assessment_obligation(engagement_id, id),
    FOREIGN KEY (engagement_id, resolved_by_attempt) REFERENCES attempt(engagement_id, id),
    CHECK (status IN ('open') OR decided_at IS NOT NULL),
    CHECK (status != 'resolved' OR resolved_by_attempt IS NOT NULL),
    CHECK (status NOT IN ('confirmed', 'dismissed') OR length(trim(decision_note)) > 0)
) STRICT;
CREATE INDEX change_record_by_obligation ON change_record(obligation_id, status);
CREATE INDEX change_record_by_status ON change_record(engagement_id, status);

CREATE TRIGGER change_record_cause_immutable
BEFORE UPDATE OF engagement_id, obligation_id, cause_type, cause_id, import_batch_id,
                 from_version_id, reason, freshness_before, detected_at, detected_by
ON change_record
BEGIN
    SELECT RAISE(ABORT, 'the cause of a change record is immutable');
END;
CREATE TRIGGER change_record_no_delete BEFORE DELETE ON change_record
BEGIN
    SELECT RAISE(ABORT, 'change records are kept as history');
END;

-- Coordination records for documentation/review work. A claim is a bounded lease; an expired
-- lease can be claimed by someone else. Claims never grant any permission.
CREATE TABLE review_task (
    id               TEXT PRIMARY KEY CHECK (id LIKE 'tsk\_%' ESCAPE '\'),
    engagement_id    TEXT NOT NULL REFERENCES engagement(id),
    kind             TEXT NOT NULL CHECK (kind IN ('triage_change', 'review_obligation',
                                                   'review_proposal', 'review_finding',
                                                   'documentation')),
    subject_id       TEXT,
    title            TEXT NOT NULL CHECK (length(trim(title)) BETWEEN 1 AND 300),
    status           TEXT NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'claimed', 'done', 'cancelled')),
    claimed_by       TEXT REFERENCES actor(id),
    claimed_at       TEXT,
    lease_expires_at TEXT,
    claim_count      INTEGER NOT NULL DEFAULT 0,
    note             TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL,
    created_by       TEXT NOT NULL REFERENCES actor(id),
    closed_at        TEXT,
    closed_by        TEXT REFERENCES actor(id),
    row_version      INTEGER NOT NULL DEFAULT 1,
    UNIQUE (engagement_id, id),
    CHECK ((status = 'claimed') = (claimed_by IS NOT NULL)),
    CHECK ((status = 'claimed') = (lease_expires_at IS NOT NULL)),
    CHECK ((status IN ('done', 'cancelled')) = (closed_by IS NOT NULL))
) STRICT;
CREATE UNIQUE INDEX review_task_one_active ON review_task(engagement_id, kind, subject_id)
    WHERE status IN ('open', 'claimed') AND subject_id IS NOT NULL;
CREATE INDEX review_task_by_status ON review_task(engagement_id, status, kind);

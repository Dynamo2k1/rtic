-- 0003_obligations: versioned control packs, assessment contexts, obligations with five
-- independent dimensions, immutable attempts, findings, and append-only status history.

CREATE TABLE control_pack (
    id              TEXT PRIMARY KEY CHECK (id LIKE 'pck\_%' ESCAPE '\'),
    workspace_id    TEXT NOT NULL REFERENCES workspace(id),
    pack_id         TEXT NOT NULL,
    version         TEXT NOT NULL,
    title           TEXT NOT NULL,
    maturity        TEXT NOT NULL CHECK (maturity IN ('experimental', 'beta', 'stable')),
    schema_version  INTEGER NOT NULL,
    content_sha256  TEXT NOT NULL CHECK (length(content_sha256) = 64),
    content         TEXT NOT NULL CHECK (json_valid(content)),
    installed_at    TEXT NOT NULL,
    installed_by    TEXT NOT NULL REFERENCES actor(id),
    UNIQUE (workspace_id, pack_id, version)
) STRICT;

CREATE TRIGGER control_pack_immutable BEFORE UPDATE ON control_pack
BEGIN
    SELECT RAISE(ABORT, 'installed pack versions are immutable; install a new version');
END;

CREATE TABLE control_template (
    id                 TEXT PRIMARY KEY CHECK (id LIKE 'ctl\_%' ESCAPE '\'),
    pack_row_id        TEXT NOT NULL REFERENCES control_pack(id),
    control_id         TEXT NOT NULL,
    title              TEXT NOT NULL,
    objective          TEXT NOT NULL,
    subject_type       TEXT NOT NULL CHECK (subject_type IN ('operation')),
    expected_evidence  TEXT NOT NULL CHECK (json_valid(expected_evidence)),
    refs               TEXT NOT NULL CHECK (json_valid(refs)),
    applicability      TEXT NOT NULL CHECK (json_valid(applicability)),
    UNIQUE (pack_row_id, control_id)
) STRICT;

CREATE TABLE assessment_context (
    id             TEXT PRIMARY KEY CHECK (id LIKE 'ctx\_%' ESCAPE '\'),
    engagement_id  TEXT NOT NULL REFERENCES engagement(id),
    label          TEXT NOT NULL CHECK (length(label) BETWEEN 1 AND 100),
    environment    TEXT NOT NULL DEFAULT '',
    description    TEXT NOT NULL DEFAULT '',   -- role/assumptions; never credentials
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES actor(id),
    UNIQUE (engagement_id, label),
    UNIQUE (engagement_id, id)
) STRICT;

CREATE TABLE assessment_obligation (
    id                      TEXT PRIMARY KEY CHECK (id LIKE 'obl\_%' ESCAPE '\'),
    engagement_id           TEXT NOT NULL,
    template_id             TEXT NOT NULL REFERENCES control_template(id),
    subject_type            TEXT NOT NULL CHECK (subject_type IN ('operation')),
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
    UNIQUE (engagement_id, template_id, subject_id, context_id),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, subject_id) REFERENCES operation(engagement_id, id),
    FOREIGN KEY (engagement_id, context_id) REFERENCES assessment_context(engagement_id, id),
    FOREIGN KEY (engagement_id, scope_version_id) REFERENCES scope_version(engagement_id, id),
    -- Invariants that must hold regardless of which code path wrote the row.
    CHECK (execution != 'blocked' OR length(trim(blocker)) > 0),
    CHECK (applicability != 'not_applicable' OR length(trim(na_reason)) > 0),
    CHECK (outcome = 'unset' OR deciding_attempt_id IS NOT NULL),
    CHECK (execution != 'completed' OR outcome != 'unset'),
    CHECK (review = 'unreviewed' OR execution = 'completed' OR applicability = 'not_applicable')
) STRICT;
CREATE INDEX obligation_by_state ON assessment_obligation(engagement_id, applicability, execution);
CREATE INDEX obligation_by_subject ON assessment_obligation(subject_id);

-- Immutable attempts. 'proposed' attempts (AI suggestions) never change an obligation until a
-- human accepts them (status -> 'recorded' happens by inserting a new attempt row).
CREATE TABLE attempt (
    id             TEXT PRIMARY KEY CHECK (id LIKE 'att\_%' ESCAPE '\'),
    engagement_id  TEXT NOT NULL,
    obligation_id  TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('recorded', 'proposed')),
    source         TEXT NOT NULL CHECK (source IN ('operator', 'ai_suggestion')),
    outcome        TEXT NOT NULL CHECK (outcome IN ('no_issue_observed', 'issue_observed',
                                                    'inconclusive')),
    performed_at   TEXT NOT NULL,
    summary        TEXT NOT NULL CHECK (length(trim(summary)) > 0),
    conditions     TEXT NOT NULL DEFAULT '',
    limitations    TEXT NOT NULL DEFAULT '',
    accepted_from  TEXT,                       -- proposed attempt this recorded one came from
    is_retest      INTEGER NOT NULL DEFAULT 0 CHECK (is_retest IN (0, 1)),
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES actor(id),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, obligation_id) REFERENCES assessment_obligation(engagement_id, id),
    FOREIGN KEY (engagement_id, accepted_from) REFERENCES attempt(engagement_id, id)
) STRICT;
CREATE INDEX attempt_by_obligation ON attempt(obligation_id, created_at);

CREATE TRIGGER attempt_immutable BEFORE UPDATE ON attempt
BEGIN
    SELECT RAISE(ABORT, 'attempts are immutable; record a new attempt');
END;
CREATE TRIGGER attempt_no_delete BEFORE DELETE ON attempt
BEGIN
    SELECT RAISE(ABORT, 'attempts are immutable; record a new attempt');
END;

CREATE TABLE attempt_evidence (
    engagement_id  TEXT NOT NULL,
    attempt_id     TEXT NOT NULL,
    evidence_id    TEXT NOT NULL,
    PRIMARY KEY (attempt_id, evidence_id),
    FOREIGN KEY (engagement_id, attempt_id) REFERENCES attempt(engagement_id, id),
    FOREIGN KEY (engagement_id, evidence_id) REFERENCES evidence_artifact(engagement_id, id)
) STRICT;

CREATE TRIGGER attempt_evidence_immutable BEFORE DELETE ON attempt_evidence
BEGIN
    SELECT RAISE(ABORT, 'attempt evidence links are immutable');
END;

-- Append-only history of every dimension change of an obligation.
CREATE TABLE obligation_event (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id  TEXT NOT NULL,
    obligation_id  TEXT NOT NULL,
    dimension      TEXT NOT NULL,
    from_value     TEXT,
    to_value       TEXT NOT NULL,
    reason         TEXT NOT NULL DEFAULT '',
    attempt_id     TEXT,
    actor_id       TEXT NOT NULL REFERENCES actor(id),
    created_at     TEXT NOT NULL,
    FOREIGN KEY (engagement_id, obligation_id) REFERENCES assessment_obligation(engagement_id, id)
) STRICT;
CREATE INDEX obligation_event_by_obligation ON obligation_event(obligation_id, seq);

CREATE TRIGGER obligation_event_append_only_u BEFORE UPDATE ON obligation_event
BEGIN
    SELECT RAISE(ABORT, 'obligation history is append-only');
END;
CREATE TRIGGER obligation_event_append_only_d BEFORE DELETE ON obligation_event
BEGIN
    SELECT RAISE(ABORT, 'obligation history is append-only');
END;

CREATE TABLE finding (
    id             TEXT PRIMARY KEY CHECK (id LIKE 'fnd\_%' ESCAPE '\'),
    engagement_id  TEXT NOT NULL REFERENCES engagement(id),
    title          TEXT NOT NULL CHECK (length(trim(title)) > 0),
    description    TEXT NOT NULL DEFAULT '',
    impact         TEXT NOT NULL DEFAULT '',
    remediation    TEXT NOT NULL DEFAULT '',
    severity       TEXT CHECK (severity IS NULL OR
                               severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    severity_basis TEXT NOT NULL DEFAULT '',     -- e.g. CVSS vector + version + assumptions
    status         TEXT NOT NULL DEFAULT 'draft'
                   CHECK (status IN ('draft', 'confirmed', 'rejected')),
    source         TEXT NOT NULL CHECK (source IN ('operator', 'ai_suggestion')),
    owner          TEXT NOT NULL DEFAULT '',
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES actor(id),
    reviewed_at    TEXT,
    reviewed_by    TEXT REFERENCES actor(id),
    review_note    TEXT NOT NULL DEFAULT '',
    row_version    INTEGER NOT NULL DEFAULT 1,
    UNIQUE (engagement_id, id),
    CHECK ((status = 'draft') = (reviewed_by IS NULL))
) STRICT;

CREATE TABLE finding_link (
    engagement_id  TEXT NOT NULL,
    finding_id     TEXT NOT NULL,
    link_type      TEXT NOT NULL CHECK (link_type IN ('derived_from_attempt', 'supporting_evidence',
                                                      'contradicting_evidence')),
    target_id      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES actor(id),
    PRIMARY KEY (finding_id, link_type, target_id),
    FOREIGN KEY (engagement_id, finding_id) REFERENCES finding(engagement_id, id)
) STRICT;

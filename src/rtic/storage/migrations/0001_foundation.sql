-- 0001_foundation: workspace, actors, programs, engagements, versioned scope, audit log.
-- Conventions: TEXT ids (ADR-0003), UTC ISO-8601 timestamps with 'Z', row_version for
-- optimistic concurrency, composite (engagement_id, id) keys so that child rows can only
-- reference parents inside the same engagement.

CREATE TABLE workspace (
    id          TEXT PRIMARY KEY CHECK (id LIKE 'wsp\_%' ESCAPE '\'),
    name        TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    created_at  TEXT NOT NULL
) STRICT;

-- Exactly one workspace row per database file.
CREATE TRIGGER workspace_single_row BEFORE INSERT ON workspace
WHEN (SELECT count(*) FROM workspace) >= 1
BEGIN
    SELECT RAISE(ABORT, 'workspace already initialized');
END;

CREATE TABLE actor (
    id            TEXT PRIMARY KEY CHECK (id LIKE 'act\_%' ESCAPE '\'),
    workspace_id  TEXT NOT NULL REFERENCES workspace(id),
    kind          TEXT NOT NULL CHECK (kind IN ('human', 'agent')),
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    created_at    TEXT NOT NULL,
    UNIQUE (workspace_id, kind, name)
) STRICT;

CREATE TABLE program (
    id            TEXT PRIMARY KEY CHECK (id LIKE 'prg\_%' ESCAPE '\'),
    workspace_id  TEXT NOT NULL REFERENCES workspace(id),
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    description   TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL REFERENCES actor(id),
    row_version   INTEGER NOT NULL DEFAULT 1,
    UNIQUE (workspace_id, name)
) STRICT;

CREATE TABLE engagement (
    id                 TEXT PRIMARY KEY CHECK (id LIKE 'eng\_%' ESCAPE '\'),
    workspace_id       TEXT NOT NULL REFERENCES workspace(id),
    program_id         TEXT NOT NULL REFERENCES program(id),
    name               TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    objective          TEXT NOT NULL CHECK (length(objective) >= 1),
    owner              TEXT NOT NULL CHECK (length(owner) >= 1),
    authorization_ref  TEXT NOT NULL CHECK (length(trim(authorization_ref)) >= 1),
    starts_on          TEXT,
    ends_on            TEXT,
    status             TEXT NOT NULL DEFAULT 'planning'
                       CHECK (status IN ('planning', 'active', 'paused', 'closed')),
    created_at         TEXT NOT NULL,
    created_by         TEXT NOT NULL REFERENCES actor(id),
    updated_at         TEXT NOT NULL,
    row_version        INTEGER NOT NULL DEFAULT 1,
    UNIQUE (program_id, name),
    CHECK (starts_on IS NULL OR ends_on IS NULL OR starts_on <= ends_on)
) STRICT;

-- Designated scope approvers. Only human actors (checked by trigger and by service).
CREATE TABLE engagement_approver (
    engagement_id  TEXT NOT NULL REFERENCES engagement(id),
    actor_id       TEXT NOT NULL REFERENCES actor(id),
    added_at       TEXT NOT NULL,
    added_by       TEXT NOT NULL REFERENCES actor(id),
    PRIMARY KEY (engagement_id, actor_id)
) STRICT;

CREATE TRIGGER engagement_approver_human_only BEFORE INSERT ON engagement_approver
WHEN (SELECT kind FROM actor WHERE id = NEW.actor_id) IS NOT 'human'
BEGIN
    SELECT RAISE(ABORT, 'only human actors can be scope approvers');
END;

CREATE TABLE scope_version (
    id                     TEXT PRIMARY KEY CHECK (id LIKE 'scv\_%' ESCAPE '\'),
    engagement_id          TEXT NOT NULL REFERENCES engagement(id),
    version_no             INTEGER NOT NULL CHECK (version_no >= 1),
    status                 TEXT NOT NULL DEFAULT 'draft'
                           CHECK (status IN ('draft', 'approved', 'superseded', 'withdrawn')),
    based_on_id            TEXT,
    source_ref             TEXT NOT NULL DEFAULT '',
    source_sha256          TEXT CHECK (source_sha256 IS NULL OR length(source_sha256) = 64),
    notes                  TEXT NOT NULL DEFAULT '',
    effective_from         TEXT,
    expires_at             TEXT,
    permitted_activities   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(permitted_activities)),
    prohibited_activities  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(prohibited_activities)),
    constraints_text       TEXT NOT NULL DEFAULT '',
    retention_text         TEXT NOT NULL DEFAULT '',
    created_at             TEXT NOT NULL,
    created_by             TEXT NOT NULL REFERENCES actor(id),
    approved_at            TEXT,
    approved_by            TEXT REFERENCES actor(id),
    row_version            INTEGER NOT NULL DEFAULT 1,
    UNIQUE (engagement_id, version_no),
    UNIQUE (engagement_id, id),
    FOREIGN KEY (engagement_id, based_on_id) REFERENCES scope_version(engagement_id, id),
    CHECK ((status IN ('approved', 'superseded')) = (approved_at IS NOT NULL AND approved_by IS NOT NULL)),
    CHECK (effective_from IS NULL OR expires_at IS NULL OR effective_from < expires_at)
) STRICT;

-- At most one open draft and one approved (active) version per engagement.
CREATE UNIQUE INDEX scope_version_one_draft
    ON scope_version(engagement_id) WHERE status = 'draft';
CREATE UNIQUE INDEX scope_version_one_approved
    ON scope_version(engagement_id) WHERE status = 'approved';

-- Approved / superseded versions are immutable except for approved -> superseded.
CREATE TRIGGER scope_version_immutable BEFORE UPDATE ON scope_version
WHEN OLD.status IN ('approved', 'superseded', 'withdrawn')
     AND NOT (OLD.status = 'approved' AND NEW.status = 'superseded'
              AND NEW.id = OLD.id AND NEW.engagement_id = OLD.engagement_id
              AND NEW.version_no = OLD.version_no
              AND NEW.source_ref = OLD.source_ref
              AND NEW.source_sha256 IS OLD.source_sha256
              AND NEW.notes = OLD.notes
              AND NEW.effective_from IS OLD.effective_from
              AND NEW.expires_at IS OLD.expires_at
              AND NEW.permitted_activities = OLD.permitted_activities
              AND NEW.prohibited_activities = OLD.prohibited_activities
              AND NEW.constraints_text = OLD.constraints_text
              AND NEW.retention_text = OLD.retention_text
              AND NEW.approved_at = OLD.approved_at
              AND NEW.approved_by = OLD.approved_by)
BEGIN
    SELECT RAISE(ABORT, 'approved scope versions are immutable');
END;

CREATE TRIGGER scope_version_no_delete BEFORE DELETE ON scope_version
BEGIN
    SELECT RAISE(ABORT, 'scope versions cannot be deleted; withdraw instead');
END;

CREATE TABLE scope_rule (
    id                TEXT PRIMARY KEY CHECK (id LIKE 'scr\_%' ESCAPE '\'),
    engagement_id     TEXT NOT NULL,
    scope_version_id  TEXT NOT NULL,
    effect            TEXT NOT NULL CHECK (effect IN ('include', 'exclude')),
    kind              TEXT NOT NULL
                      CHECK (kind IN ('host', 'domain_suffix', 'cidr', 'url_prefix', 'asset_id')),
    value_raw         TEXT NOT NULL CHECK (length(value_raw) BETWEEN 1 AND 2048),
    value_norm        TEXT NOT NULL CHECK (length(value_norm) BETWEEN 1 AND 2048),
    ports             TEXT CHECK (ports IS NULL OR json_valid(ports)),
    schemes           TEXT CHECK (schemes IS NULL OR json_valid(schemes)),
    rule_key          TEXT NOT NULL,  -- canonical effect|kind|value|ports|schemes, for dedup
    note              TEXT NOT NULL DEFAULT '',
    position          INTEGER NOT NULL,
    created_at        TEXT NOT NULL,
    created_by        TEXT NOT NULL REFERENCES actor(id),
    FOREIGN KEY (engagement_id, scope_version_id) REFERENCES scope_version(engagement_id, id),
    UNIQUE (scope_version_id, rule_key)
) STRICT;

CREATE INDEX scope_rule_by_version ON scope_rule(scope_version_id, position);

-- Rules can only change while their version is a draft.
CREATE TRIGGER scope_rule_insert_draft_only BEFORE INSERT ON scope_rule
WHEN (SELECT status FROM scope_version WHERE id = NEW.scope_version_id) IS NOT 'draft'
BEGIN
    SELECT RAISE(ABORT, 'scope rules can only be added to a draft version');
END;
CREATE TRIGGER scope_rule_update_draft_only BEFORE UPDATE ON scope_rule
WHEN (SELECT status FROM scope_version WHERE id = OLD.scope_version_id) IS NOT 'draft'
BEGIN
    SELECT RAISE(ABORT, 'rules of a non-draft scope version are immutable');
END;
CREATE TRIGGER scope_rule_delete_draft_only BEFORE DELETE ON scope_rule
WHEN (SELECT status FROM scope_version WHERE id = OLD.scope_version_id) IS NOT 'draft'
BEGIN
    SELECT RAISE(ABORT, 'rules of a non-draft scope version are immutable');
END;

-- Append-only audit log of mutations, policy decisions, approvals, denials and exports.
CREATE TABLE audit_event (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    id             TEXT NOT NULL UNIQUE CHECK (id LIKE 'aud\_%' ESCAPE '\'),
    workspace_id   TEXT NOT NULL REFERENCES workspace(id),
    engagement_id  TEXT REFERENCES engagement(id),
    actor_id       TEXT NOT NULL REFERENCES actor(id),
    action         TEXT NOT NULL,
    subject_type   TEXT NOT NULL,
    subject_id     TEXT,
    outcome        TEXT NOT NULL CHECK (outcome IN ('success', 'denied')),
    detail         TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(detail)),
    request_id     TEXT,
    created_at     TEXT NOT NULL
) STRICT;

CREATE INDEX audit_event_by_engagement ON audit_event(engagement_id, seq);
CREATE INDEX audit_event_by_subject ON audit_event(subject_type, subject_id);

CREATE TRIGGER audit_event_no_update BEFORE UPDATE ON audit_event
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;
CREATE TRIGGER audit_event_no_delete BEFORE DELETE ON audit_event
BEGIN
    SELECT RAISE(ABORT, 'audit events are append-only');
END;

-- 0004_proposals: attributable draft contributions (observations, review notes, obligation
-- proposals) with human decisions, plus idempotency keys for draft writes.

CREATE TABLE proposal (
    id              TEXT PRIMARY KEY CHECK (id LIKE 'prp\_%' ESCAPE '\'),
    engagement_id   TEXT NOT NULL REFERENCES engagement(id),
    kind            TEXT NOT NULL CHECK (kind IN ('observation', 'review_note', 'obligation')),
    subject_id      TEXT,
    text            TEXT NOT NULL CHECK (length(trim(text)) > 0),
    confidence      TEXT CHECK (confidence IS NULL OR confidence IN ('low', 'medium', 'high')),
    payload         TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(payload)),
    evidence_ids    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(evidence_ids)),
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'accepted', 'rejected')),
    source          TEXT NOT NULL CHECK (source IN ('operator', 'ai_suggestion')),
    client_key      TEXT CHECK (client_key IS NULL OR length(client_key) BETWEEN 1 AND 100),
    created_at      TEXT NOT NULL,
    created_by      TEXT NOT NULL REFERENCES actor(id),
    decided_at      TEXT,
    decided_by      TEXT REFERENCES actor(id),
    decision_note   TEXT NOT NULL DEFAULT '',
    result_id       TEXT,                       -- e.g. the obligation created on acceptance
    UNIQUE (engagement_id, id),
    CHECK ((status = 'open') = (decided_by IS NULL))
) STRICT;
CREATE UNIQUE INDEX proposal_client_key ON proposal(engagement_id, created_by, client_key)
    WHERE client_key IS NOT NULL;
CREATE INDEX proposal_by_status ON proposal(engagement_id, status, kind);

ALTER TABLE attempt ADD COLUMN client_key TEXT
    CHECK (client_key IS NULL OR length(client_key) BETWEEN 1 AND 100);
CREATE UNIQUE INDEX attempt_client_key ON attempt(engagement_id, created_by, client_key)
    WHERE client_key IS NOT NULL;

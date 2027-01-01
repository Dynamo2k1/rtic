-- Somebody decided to live with a confirmed finding until a certain day. The decision is fixed once
-- written: it can only be ended, and a renewal is a new row. Whether it still holds is computed
-- from "until" on every read.
CREATE TABLE risk_acceptance (
    id             TEXT PRIMARY KEY CHECK (id LIKE 'rsk\_%' ESCAPE '\'),
    engagement_id  TEXT NOT NULL,
    finding_id     TEXT NOT NULL,
    owner          TEXT NOT NULL CHECK (length(trim(owner)) BETWEEN 1 AND 200),
    reason         TEXT NOT NULL CHECK (length(trim(reason)) > 0),
    until          TEXT NOT NULL CHECK (until GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]'),
    created_at     TEXT NOT NULL,
    created_by     TEXT NOT NULL REFERENCES actor(id),
    ended_at       TEXT,
    ended_by       TEXT REFERENCES actor(id),
    end_note       TEXT NOT NULL DEFAULT '',
    CHECK ((ended_at IS NULL) = (ended_by IS NULL)),
    FOREIGN KEY (engagement_id, finding_id) REFERENCES finding(engagement_id, id)
) STRICT;
CREATE UNIQUE INDEX risk_acceptance_one_open ON risk_acceptance(finding_id) WHERE ended_at IS NULL;
CREATE INDEX risk_acceptance_by_engagement ON risk_acceptance(engagement_id);
CREATE TRIGGER risk_acceptance_fixed BEFORE UPDATE ON risk_acceptance
WHEN OLD.ended_at IS NOT NULL OR NEW.id IS NOT OLD.id OR NEW.finding_id IS NOT OLD.finding_id
    OR NEW.engagement_id IS NOT OLD.engagement_id OR NEW.owner IS NOT OLD.owner
    OR NEW.reason IS NOT OLD.reason OR NEW.until IS NOT OLD.until
    OR NEW.created_at IS NOT OLD.created_at OR NEW.created_by IS NOT OLD.created_by
BEGIN
    SELECT RAISE(ABORT, 'an accepted risk is fixed: end it or renew it');
END;
CREATE TRIGGER risk_acceptance_no_delete BEFORE DELETE ON risk_acceptance
BEGIN
    SELECT RAISE(ABORT, 'an accepted risk is fixed: end it or renew it');
END;

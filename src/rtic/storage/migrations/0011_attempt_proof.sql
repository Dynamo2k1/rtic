-- What evidence is for in an attempt, and the words in it that show the result. Whether the quote
-- really stands in the evidence is computed on every read (rtic.evidence.quotes) and never stored,
-- so an edited or restored record cannot claim a match.
-- NULL means "not stated": attempts from before this migration were never asked.
ALTER TABLE attempt_evidence ADD COLUMN role TEXT
    CHECK (role IS NULL OR role IN ('proof', 'baseline', 'context'));
ALTER TABLE attempt_evidence ADD COLUMN quote TEXT
    CHECK (quote IS NULL OR length(quote) BETWEEN 1 AND 4000);
ALTER TABLE attempt ADD COLUMN not_tried TEXT;
CREATE TRIGGER attempt_evidence_no_update BEFORE UPDATE ON attempt_evidence
BEGIN
    SELECT RAISE(ABORT, 'attempt evidence links are immutable');
END;

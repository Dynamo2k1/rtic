-- Filters and sort order of a list under a name. They belong to the workspace, not to one
-- engagement: a view made once is there in the next engagement too. Archives leave them out.
CREATE TABLE saved_view (
    id            TEXT PRIMARY KEY CHECK (id LIKE 'viw\_%' ESCAPE '\'),
    workspace_id  TEXT NOT NULL REFERENCES workspace(id),
    page          TEXT NOT NULL CHECK (page IN ('matrix', 'results')),
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 60),
    query         TEXT NOT NULL CHECK (json_valid(query)),
    created_at    TEXT NOT NULL,
    created_by    TEXT NOT NULL REFERENCES actor(id)
) STRICT;
CREATE UNIQUE INDEX saved_view_name ON saved_view(workspace_id, page, name COLLATE NOCASE);

# Phase 4b: Basic export and recovery

**Status:** verified (2026-11-29). With this, the **headless MVP (spec phases 1–4 plus export and recovery) is complete**.

## Evidence
| Requirement | Evidence |
|---|---|
| Versioned archive: manifest, IDs, schema version, scope history, obligations, attempts, findings, audit, evidence metadata (§13) | `reporting/archive.py`, archive format v1 (`.rticx`, owner-only permissions, atomic write) |
| Restore on a fresh isolated workspace with the same IDs, links, counts and evidence hashes (§13, §19) | `test_export_restore_roundtrip_is_identical`: every exported table compared row by row, coverage identical, scope history v1 superseded / v2 approved / v3 draft replayed through the immutability triggers, FTS rebuilt; CLI: `test_cli_export_restore_and_backup` |
| Reject malformed archives; no traversal; size and ratio caps; no embedded code (§13) | `test_malicious_archives_rejected` (tampered data, `../` entry, extra `plugin.py`, wrong format version, compression bomb). Nothing is written on rejection |
| Explicit collision handling (§13) | an existing engagement is refused (`Conflict`); actors, programs and identical packs are remapped and reported; a different pack under the same version is refused |
| Export restricted (§9, §16) | human only (`export` permission), audited, refuses overwrite unless asked (`test_export_and_backup_are_human_only`, `test_export_refuses_overwrite`) |
| No secrets in exports | `test_archive_has_no_plaintext_secrets` |
| Consistent SQLite backup and tested restore (§13) | `backup_workspace` uses the SQLite online backup API plus the redaction key and a hashed manifest. `restore_backup` goes into a new workspace only, with hash, integrity and count verification. Tamper detection tested |

## Commands and results
```
uv run pytest -q → 284 passed
scripts/smoke.sh → SMOKE OK (now covers import, plan, coverage, export and verified restore)
```

## Limitations
- Phase 5 update: archives from an older schema restore into a newer one (format v2 accepts v1), relying on additive migrations. Archives from a newer schema are refused.
- Archives are not encrypted. They contain only redacted data, but still treat them as sensitive.
- Interrupted backups delete their partial directory. Disk-full errors surface as errors. Neither was fault-injected.

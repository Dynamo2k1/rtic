# ADR-0016: Scanner results are kept apart from findings

- **Status:** accepted (2026-12-31).

## Context
Scanners such as Nuclei report problems. RTIC had no place for "this tool says X here". Importing them as findings
would break the rule that a finding is a human conclusion with reviewed evidence. Tools that do so fill up with
duplicates and false positives, and close findings when a later, smaller scan does not repeat them.

## Decision
1. A **scanner result** (`res_`) is a layer between evidence and findings. It is what a tool claimed about a place,
   with status *new*, *dismissed* (with a reason) or *promoted*. It never counts as coverage.
2. **Same result or not** is decided by a named, versioned recipe. `nuclei/1` compares template, matcher, place
   (origin and path, or host and port), query parameter names and the fuzzed parameter. Values are ignored. The
   compared fields are stored and shown. A changed rule gets a new recipe name; stored results keep theirs.
3. Every reported row is kept as a **sighting** with its own evidence and severity. The result shows the newest values.
4. **Importing decides nothing.** A result missing from the latest import is marked *not in latest scan* and stays
   as it was. A dismissed result that is reported again stays dismissed and is marked *seen again*.
5. Only a human can dismiss, reopen or promote. Promoting makes one draft finding from one or more results. The
   draft keeps the tool's text and rating, marked as unreviewed, and can only be confirmed like any other finding.
6. A web result creates its host and web origin, because the scanner reached them. It never creates an operation; it
   links one only if exactly one is known at that path.
7. Requests, responses, curl commands, encoded templates and out-of-band interactions are not stored. Values a
   template extracted are often secrets, so RTIC keeps only their number and keyed fingerprints.

## Consequences
Migration 0010 rebuilds `evidence_artifact` and `finding_link` to allow the new kinds. The archive format becomes
version 4; older archives still restore. Later scanner adapters (SARIF, Nessus, Prowler) can use the same layer.
Findings from scanners take one more step, on purpose.

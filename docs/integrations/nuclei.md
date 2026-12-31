# Nuclei import

`rtic import file <engagement> results.jsonl --format nuclei` reads what `nuclei -jsonl` or `-json-export` wrote.
`rtic watch` detects these files too. RTIC never runs Nuclei or a template.

| Property | Value |
|---|---|
| Adapter | `nuclei` v1 (`src/rtic/ingestion/nuclei.py`), no extra dependency |
| Verified with | synthetic files that use the field names in Nuclei's source code, and one published sample line. Large genuine files are not tested |
| Imported | template ID, name, matcher, severity, CVSS vector, CWE, CVE, description, remediation, references, tags, place |
| Not stored | request, response, curl command, encoded template, local paths, out-of-band interactions; extracted values are counted and fingerprinted only |
| Skipped | rows with `matcher-status: false` (counted in a warning), `file` results (no network target) |
| Scope | the place each result names is checked like any import; out-of-scope results are quarantined |

An empty file is refused: it cannot show whether the scan found nothing or did not finish.

## Working with results
A result is not a finding ([ADR-0016](../decisions/0016-scanner-results.md)).

```bash
rtic result list <engagement> --status new
rtic result dismiss <engagement> res_... --reason "Public by design"
rtic result promote <engagement> res_... res_...    # one draft finding from both
rtic result reopen <engagement> res_...
```

In the workbench, open **Scanner results** (`g n`). After a second import, *not in latest scan* means only that the
newest file does not contain the result. Retest to find out whether it is fixed.

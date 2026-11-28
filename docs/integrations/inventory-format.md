# Generic inventory import (JSON / CSV), format v1

`rtic import file <engagement> <file> --format json|csv`

Use this for operator-maintained or tool-exported lists of web endpoints.

## JSON
A list of objects, or `{"items": [...]}`:
```json
[
  {"url": "https://app.example.test/api/items", "method": "GET", "source_id": "inv-1",
   "observed_at": "2026-11-01T10:00:00Z"}
]
```

## CSV
UTF-8 with a header row. Column names are case-insensitive:
```csv
url,method,source_id,observed_at
https://app.example.test/api/items,GET,csv-1,2026-11-01T10:00:00Z
```

## Fields
| Field | Required | Notes |
|---|---|---|
| `url` | yes | Absolute URL. Relative or oversized values are rejected per row |
| `method` | no | Default `GET`. Must be an HTTP token |
| `source_id` | no | Stable upstream identifier, kept as provenance (`inventory:<source_id>`) |
| `observed_at` | no | Free-form timestamp (≤ 64 chars), stored as observed |

Any other column is **ignored**. It is not stored, evaluated or rendered, which includes spreadsheet formulas.
Scope classification, quarantine, redaction (query values) and dedup are the same as for HAR. No evidence body is
produced beyond the redacted URL.

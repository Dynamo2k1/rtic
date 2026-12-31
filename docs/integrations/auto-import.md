# Auto-import folder (`rtic watch`)

Point RTIC at a folder, and every new export you save there is imported automatically: Burp *Save items* XML,
HAR from a browser or proxy, OpenAPI or Swagger definitions, nmap, Nessus, SharpHound, Nuclei, ffuf, httpx,
subfinder and Prowler output, and JSON or CSV inventories. Open workbench
pages refresh within about 5 seconds (live updates).

```bash
rtic watch <engagement-id> ~/engagements/web-a/drop             # keep watching (Ctrl+C stops)
rtic watch <engagement-id> ~/engagements/web-a/drop --once      # one pass, for scripts or cron
rtic --json watch <engagement-id> <folder> --once               # one JSON line per file
rtic watch <engagement-id> <folder> --base-url https://staging.example.test/api   # OpenAPI relative servers
```

## What it does
- **Same pipeline as a manual import.** Validate, redact secrets, classify scope (out-of-scope entries are
  quarantined), commit atomically, and audit under your name. An engagement without an approved scope
  refuses imports, and the watcher reports that and keeps going.
- **Format detection** from the extension and the first 4 KiB: `.har`; `.xml` with an `<items>` root (Burp);
  `.yaml`/`.yml`/`.json` with `openapi`/`swagger`; `.json` HAR (`"log"`) or inventory lists; `.csv` with a
  `url` column; nmap XML, Nessus files and the JSON of SharpHound, Nuclei, ffuf, httpx, subfinder and Prowler by their first keys. Anything else is reported as `skipped` and never guessed.
- **Waits for complete files.** A file is imported only after its size and modification time are unchanged
  across a full poll and it is at least `--settle` seconds old (default 2). A Burp export still being written
  is not read half-finished.
- **Imports once.** Identical content is never imported twice, even under another name (`duplicate`). A file
  whose content changes is imported again as a new batch, and change detection then explains what changed
  and which conclusions are stale. Handled files are remembered in `<workspace>/watch/<engagement>.json`
  across restarts.

## What it never does
- It never moves, renames, deletes or modifies your files (tested).
- It never follows symlinks, descends into subfolders, or reads hidden or temporary files (`.part`, `.tmp`,
  `.crdownload`, `~`).
- It never fetches anything or contacts any host. RTIC only learns what you export (ADR-0008).
- It never runs as an AI client: watching needs the IMPORT permission, which agent actors do not have.

## Typical setup with Burp
1. Create a folder per engagement, for example `~/engagements/web-a/drop`.
2. Run `rtic watch <engagement> ~/engagements/web-a/drop`, or leave `rtic ui` and the watcher running in two
   terminals.
3. In Burp, select items in Proxy → HTTP history, choose *Save items*, keep base64 on, and save into that
   folder. The import appears in the terminal and in the workbench within seconds.

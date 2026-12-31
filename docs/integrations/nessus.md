# Nessus

RTIC reads a scan that you exported from Nessus (**Export → Nessus**, a `.nessus` file). It never talks to a Nessus server.

```bash
rtic import file <engagement> scan.nessus --format nessus
rtic result list <engagement> --tool nessus
rtic plan <engagement> --pack network       # obligations for the services it found
```
`rtic watch` recognizes these files too. The import form in the workbench has the same option. It needs the optional
`rtic[burp]` dependency (defusedxml), like the Burp and nmap importers.

| In the file | In RTIC |
|---|---|
| item rated low to critical | a [scanner result](nuclei.md#working-with-results) with severity, CVEs, weakness, solution and, for local checks, the installed and fixed version |
| port named by any item | a service in the inventory. A service that nmap identified keeps its details |
| informational item, compliance check | counted in the import summary |
| host scanned without a login | counted in the import summary, because such a scan misses most local problems |

**The same problem from two tools** stays two results. Select both and choose *Make one draft finding*.

**Severity** is the one in the file. Nessus can base it on CVSS 2, 3 or 4, and the file does not say which. CVSS 3.1 and
4.0 vectors are scored; CVSS 2 and 3.0 vectors are kept as text.

**Never read:** the scan policy (it can hold passwords in clear text), attachments, compliance values and the names of
accounts used to log in. Of the raw plugin output, only version lines are kept; look up the rest in your own file.

**Tested with** a synthetic file and 12 published files (up to 1.4 MB, the oldest from 2013). Files with only a policy, and Nessus
format version 1, are refused.

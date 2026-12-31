# Prowler and cloud accounts

RTIC reads the file that Prowler saved. It never runs Prowler, has no cloud credentials and contacts no provider.

```bash
prowler aws -M json-ocsf                                   # you run this, not RTIC
rtic scope add-rule <engagement> include --kind asset_id aws:111122223333    # then approve the scope
rtic import file <engagement> prowler-output-*.ocsf.json --format prowler
rtic pack install cloud && rtic plan <engagement> --pack cloud
rtic result list <engagement> --tool prowler
```
`rtic watch` recognizes these files too. The account in the scope rule is `provider:account`, exactly as Prowler names
them. If the account is not in scope, the import quarantines its rows and prints the rule that is missing.

| Verdict in the file | In RTIC |
|---|---|
| `FAIL` | a [scanner result](nuclei.md#working-with-results): a claim to dismiss or turn into a draft finding |
| `FAIL`, muted in Prowler | the same, marked as muted. Someone hid it; that does not make it pass |
| `PASS` | evidence you can cite and quote. It sets no outcome |
| `MANUAL` | evidence, and counted in the import summary: Prowler could not decide |

An account appears as six subjects: the account, storage, databases, network, compute, and keys and secrets. The `cloud`
pack plans 25 obligations for them, not one per resource. An area without reported resources stays **unknown**, because
the scan may have been limited. If a failed check passes in a later file, the result shows it and stays open until you
record a retest. Why: [ADR-0017](../decisions/0017-cloud-accounts-as-areas.md).

**Never read:** the raw resource configuration (it can hold passwords), labels, tags and notes.

**Tested with** a synthetic file and Prowler's own published samples for AWS, Azure and Google Cloud (OCSF 1.4). The newer
fields come from Prowler's source code. Not supported: Prowler 3, Prowler's CSV, and rows without an account, such as
Kubernetes rows from versions before 5.19.

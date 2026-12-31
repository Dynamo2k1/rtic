# SharpHound import and the active-directory pack

`rtic import file <engagement> users.json --format sharphound` reads the JSON files the SharpHound collector
writes for BloodHound. `rtic watch` detects them too. RTIC never runs a collector or contacts a domain.

| Property | Value |
|---|---|
| Adapter | `sharphound` v1 (`src/rtic/ingestion/sharphound.py`), no extra dependency |
| Verified with | JSON formats 5 and 6 from BloodHound CE's own test data (`fixtures/third-party/bloodhound-ce/`, Apache-2.0) |
| Imported | users, computers, groups and domains: identity, the flags control applicability needs, SPNs, operating system, functional level, trust attributes |
| Not imported | descriptions and every `*password` property, e-mail, title, home directory, logon script, ACL entries and members (counted only), sessions, local groups, user rights; GPOs, OUs, containers and certificate services |
| Unknown | a flag the collector did not report stays *not reported*, and is never treated as off |
| Scope | a computer is classified by its host name, everything else by its domain. Include both the domain and `*.domain` |

Unzip the collector's archive first and import one JSON file at a time, or drop the files into a watched folder.
RTIC does not compute attack paths. Use BloodHound for that, and RTIC for what must be assessed and what was.

## In RTIC
- `rtic inventory entities <engagement> [--type user]` lists the objects and the flags that are on.
- A flag that changes between imports is *material*: conclusions about that object become stale.
- `rtic import diff` lists new, changed and not re-observed objects. "Not re-observed" covers only the object
  types and domain the file contains.

## The `active-directory` pack
`rtic pack install active-directory`, then `rtic plan <engagement> --pack active-directory`. Eleven
experimental controls:

| Control | Applies when |
|---|---|
| AD-KERBEROAST | enabled user with a service principal name |
| AD-ASREP-ROAST | enabled user without Kerberos pre-authentication |
| AD-UNCONSTRAINED-DELEGATION | enabled user or computer trusted for unconstrained delegation, and every domain controller |
| AD-CONSTRAINED-DELEGATION | enabled user or computer allowed to delegate to services |
| AD-RBCD | computer with resource-based constrained delegation |
| AD-ACCOUNT-PASSWORD-FLAGS | enabled user whose password never expires or is not required |
| AD-LOCAL-ADMIN-PASSWORDS | enabled computer that is not a domain controller |
| AD-PRIVILEGED-ACCOUNTS | well-known privileged groups, and enabled accounts with adminCount set |
| AD-SID-HISTORY | object that carries SID history |
| AD-DOMAIN-TRUSTS | domain with trusts |
| AD-DOMAIN-BASELINE | every domain |

An ordinary account is *unknown* for AD-PRIVILEGED-ACCOUNTS, because a missing adminCount does not prove that it
has no privileges through nesting or ACLs.

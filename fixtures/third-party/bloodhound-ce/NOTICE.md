# BloodHound CE test fixtures (SharpHound JSON)

Sample SharpHound collector output from the BloodHound Community Edition repository's own test fixtures. Used
unmodified to check that the SharpHound adapter reads the format the collector actually emits.

- **Source:** https://github.com/SpecterOps/BloodHound, commit `534dff5a207deb33012c31f4f207c47e358fee2e`
  (fetched 2026-11-30)
- **Paths:** `cmd/api/src/services/graphify/fixtures/`
  - `v6/` ← `Version6JSON/raw/{users,computers,domains,groups}.json` (lab domain `TESTLAB.LOCAL`, format v6)
  - `v6-all/` ← `Version6AllJSON/raw/{users,computers,domains}.json` (lab domain `ESC1.LOCAL`, collection
    method *All*; user objects carry the `userpassword`/`unixpassword`/`unicodepassword`/`sfupassword`
    properties, here null)
  - `v5/` ← `Version5JSON/raw/{users,computers}.json` (format v5)
- **Licence:** Apache License 2.0, copied in `LICENSE` in this folder. Copyright SpecterOps, Inc.
- **Changes:** none. The files are byte-for-byte copies.
- **Content:** lab domains created by the BloodHound developers for testing. No production directory data.

| File here | SHA-256 |
|---|---|
| v5/computers.json | 0654f6a4e31d4b003ec1f0be6b60f55b1a567bd2b9ffc74a17976c3b4e5830ab |
| v5/users.json | c578095a1abdbc5740d9c025b8a83ae976b6b0908dc0c44a2844a41400fa96d8 |
| v6-all/computers.json | 66ddd506c0fa41d5854a5b4aca8eea003ff142fc0249d15148ce27c70135994a |
| v6-all/domains.json | 841e72abe3b65d5bdcb7ccc008e89a4c90369e7fa38176ed342facdf19110fe2 |
| v6-all/users.json | 540f487556641040a625c651e13f286531a566a48f52cffbef94f9b611fbeb48 |
| v6/computers.json | e970efba667e7d8fe4c60bcb0f211c70f450eda867725504f3a7eb89bf1ee046 |
| v6/domains.json | 02943a619ccec0710127a952a55cade7dc9c1317154dd5c520c88c415c7548d5 |
| v6/groups.json | 4ea21724524282b59b20d5195e51b622ada523568818bcb223b8da57f4d7fd78 |
| v6/users.json | 220c659efc60cbf74f645d6a8bd5864563b10a48cee11d86f32499d29bfbf12a |

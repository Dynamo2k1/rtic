# Security policy

RTIC stores sensitive assessment data. Please report vulnerabilities privately.

- **Contact:** _to be set by the maintainer before the first public release_. Until then, report privately to the
  repository owner. Do not open public issues for vulnerabilities.
- **Scope:** isolation failures between engagements, permission bypasses (for example an agent actor approving scope),
  scope classification that wrongly returns `allow`, secret leakage into model-visible output, and unsafe parsing of
  imported files.
- **Out of scope:** attacks that need code execution as the same OS user (see docs/THREAT_MODEL.md).

RTIC is pre-alpha. It has no security certification and has not had an independent review.

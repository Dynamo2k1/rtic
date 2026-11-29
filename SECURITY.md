# Security policy

RTIC stores sensitive assessment data. Please report vulnerabilities privately.

- **Contact:** e-mail **dynamo89247@gmail.com** with "RTIC security" in the subject, or use GitHub's
  **Report a vulnerability** button (Security tab) on https://github.com/Dynamo2k1/rtic. Please do not open
  public issues for vulnerabilities. Include the RTIC version, steps to reproduce (synthetic data only), and
  the impact.
- **Response:** best effort by a single maintainer. Expect an acknowledgement, a fix or mitigation plan, and
  credit if you want it.
- **Scope:** isolation failures between engagements, permission bypasses (for example an agent actor approving scope),
  scope classification that wrongly returns `allow`, secret leakage into model-visible output, and unsafe parsing of
  imported files.
- **Out of scope:** attacks that need code execution as the same OS user (see docs/THREAT_MODEL.md).

RTIC 0.1.0 is alpha software. It has no security certification and has not had an independent review
(docs/release/SECURITY_REVIEW.md lists what was checked and the residual risks).

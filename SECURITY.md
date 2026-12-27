# Security Policy — JAVA1KIND Release Evidence Gate

## Design commitments

- Standard-library Python 3 only; no third-party dependencies to audit.
- Zero network calls; no telemetry; no account or token required.
- Reads only files inside the workflow workspace; paths that resolve
  outside the workspace are refused.
- Writes a single JSON evidence bundle at the configured output path.
- Recommended workflow permission: `contents: read` only.

## Honest limits

- Hash evidence proves integrity against a recorded manifest; it is not a
  cryptographic signature and does not prove publisher identity.
- SBOM validation is structural, not a vulnerability or full-schema check.
- No independent security audit has been performed on this release
  candidate.

## Reporting

Report suspected vulnerabilities via the contact pathway at
https://java1kind.xyz. Do not include secrets or private repository
contents in a report.

Copyright © 2026 Devin B. Royal. All Rights Reserved.

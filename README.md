# JAVA1KIND Release Evidence Gate

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.

## Proprietary source snapshot

This repository contains proprietary JAVA1KIND™ source code created by Devin B. Royal. Publication of this source does not grant a licence to use, copy, modify, distribute, or create derivative works, except where a separate licence file in this repository expressly grants those rights.

Repository visibility at publication: **public**.

### Included source components

- `.` — source component `github-marketplace-campaign/actions/release-evidence-gate` (17 files)

Runtime state, credentials, private keys, environment files, dependency directories, databases, logs, backups, and generated build caches were excluded from this snapshot.

---

## Project README

# JAVA1KIND Release Evidence Gate

**Prove what you shipped — in the workflow, with no account, no token, and no network calls.**

A GitHub Action that turns a release into verifiable evidence: a deterministic
SHA-256 manifest of your artifacts, structural validation of your CycloneDX or
SPDX SBOM, a licence-allowlist policy check, and a hash-chained evidence
bundle written to the job summary and a JSON file you can archive.

Part of the JAVA1KIND™ enterprise technology ecosystem —
[java1kind.xyz](https://java1kind.xyz). This Action is free. Enterprise
evaluation, licensing, and support pathways are at java1kind.xyz.

> Status: release candidate v1.0.0-rc.1. Not yet published to GitHub
> Marketplace. Licensed under Apache-2.0 (approved 2026-12-27; see `LICENSE` and `NOTICE`). Publisher repository pending JAVA1KIND organization creation.

## Why

Supply-chain tooling usually means another account, another token, a SaaS
upload of your SBOM, or features gated behind GitHub Advanced Security on
private repositories. This gate is deliberately small and auditable:

- **No account, no token, no egress.** Standard-library Python only; the
  Action makes zero network calls and needs no secrets.
- **Works on private repositories** without GHAS.
- **Deterministic.** Same files in, same manifest hash out — across runs
  and runners.
- **Evidence, not vibes.** Every run emits a JSON bundle whose SHA-256 can
  be hash-chained to the previous release, so tampering or drift is visible.
- **Honest scope.** It does not scan for CVEs, generate SBOMs, or sign
  artifacts. Pair it with Syft/Trivy/CodeQL for those; this gate proves
  integrity and policy over what they produced.

## Installation & usage

```yaml
name: Release evidence
on: [push]
permissions:
  contents: read
jobs:
  evidence:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: <publisher>/java1kind-release-evidence-gate@v1
        with:
          paths: |
            dist/**
          sbom-path: sbom.cdx.json
          require-sbom: "true"
          license-allowlist: |
            MIT
            Apache-2.0
            BSD-3-Clause
      - uses: actions/upload-artifact@v4
        with:
          name: release-evidence
          path: release-evidence.json
```

`<publisher>` is finalized at Marketplace publication (JAVA1KIND
organization decision pending).

## Inputs

| Input | Required | Default | Description |
|---|---|---|---|
| `paths` | yes | — | Newline/comma separated file globs for the manifest |
| `sbom-path` | no | `""` | CycloneDX or SPDX JSON SBOM to validate |
| `require-sbom` | no | `"false"` | Fail when no SBOM is supplied |
| `license-allowlist` | no | `""` | Licence IDs allowed in the SBOM |
| `fail-on-license-violation` | no | `"true"` | Fail vs. advisory on licence violations |
| `expected-manifest` | no | `""` | Expected manifest JSON for tamper checking |
| `evidence-output` | no | `release-evidence.json` | Evidence bundle path |
| `previous-evidence-hash` | no | `""` | Prior bundle SHA-256, to hash-chain releases |

## Outputs

`result` (pass/fail), `file-count`, `manifest-sha256`, `evidence-sha256`,
`evidence-path`, `sbom-component-count`.

## Permissions & security

The Action needs only `contents: read` (for checkout by your workflow). It
reads files inside the workspace, refuses paths that escape it, writes one
JSON evidence file, and makes no network calls. See `SECURITY.md`.

## Local test

No Docker required:

```bash
python3 -m unittest discover -s tests -v
python3 src/gate.py --workspace . --paths "dist/**" \
  --sbom-path sbom.cdx.json --license-allowlist "MIT,Apache-2.0" \
  --fail-on-license-violation
```

## Lineage & honest limits

Built fresh as a small, auditable core from JAVA1KIND integrity work
(AURICORE artifact-integrity research and the Provenance hash-chain
platform). It is not AURICORE itself, carries no certification, and has not
had an independent security audit. SBOM validation is structural
(format, components, licences), not a full schema or vulnerability check.

## Support & enterprise

- Website: https://java1kind.xyz
- Portfolio: https://java1kind.org
- Enterprise evaluation, licensing, OEM and support inquiries: via
  java1kind.xyz (inquiry pathway to be linked at publication).

Copyright © 2026 Devin B. Royal. All Rights Reserved.

---

Created by Devin B. Royal

Copyright © 2026 Devin B. Royal. All Rights Reserved.

# Copyright © 2026 Devin B. Royal. All Rights Reserved.
"""JAVA1KIND Release Evidence Gate.

Deterministic, offline release-evidence checks for CI:
  * SHA-256 manifest over matched artifact files
  * optional expected-manifest tamper check
  * CycloneDX / SPDX SBOM structural validation
  * licence-allowlist policy over SBOM components
  * hash-chained evidence bundle (JSON) + GitHub job summary

Standard library only. No network access, no token, no telemetry.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import sys
from pathlib import Path

VERSION = "1.0.0-rc.1"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonical_json(data: object) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def split_list(raw: str) -> list[str]:
    items: list[str] = []
    for part in raw.replace(",", "\n").splitlines():
        part = part.strip()
        if part:
            items.append(part)
    return items


def resolve_files(workspace: Path, patterns: list[str]) -> tuple[list[Path], list[str]]:
    """Expand globs inside workspace. Returns (files, violations)."""
    violations: list[str] = []
    found: dict[str, Path] = {}
    root = workspace.resolve()
    for pattern in patterns:
        matches = glob.glob(pattern, root_dir=root, recursive=True)
        if not matches:
            violations.append(f"no files matched pattern: {pattern}")
            continue
        for match in matches:
            candidate = (root / match).resolve()
            if root != candidate and root not in candidate.parents:
                violations.append(f"path escapes workspace, refused: {match}")
                continue
            if candidate.is_dir():
                continue
            if not candidate.is_file():
                violations.append(f"not a regular file, skipped: {match}")
                continue
            found[candidate.relative_to(root).as_posix()] = candidate
    return [found[key] for key in sorted(found)], violations


def build_manifest(workspace: Path, files: list[Path]) -> list[dict[str, object]]:
    root = workspace.resolve()
    return [
        {
            "path": path.relative_to(root).as_posix(),
            "sha256": sha256_file(path),
            "size_bytes": path.stat().st_size,
        }
        for path in files
    ]


def load_expected_manifest(path: Path) -> dict[str, str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("files"), list):
        return {str(e["path"]): str(e["sha256"]) for e in data["files"]}
    if isinstance(data, dict):
        return {str(k): str(v) for k, v in data.items()}
    raise ValueError("expected manifest must be an object or contain a 'files' list")


def check_expected(manifest: list[dict[str, object]], expected: dict[str, str]) -> list[str]:
    violations: list[str] = []
    actual = {str(e["path"]): str(e["sha256"]) for e in manifest}
    for path, digest in sorted(expected.items()):
        if path not in actual:
            violations.append(f"expected file missing from manifest: {path}")
        elif actual[path] != digest:
            violations.append(f"hash mismatch (tamper or stale manifest): {path}")
    for path in sorted(actual):
        if path not in expected:
            violations.append(f"unexpected file not in expected manifest: {path}")
    return violations


def _cyclonedx_licenses(component: dict) -> list[str]:
    licenses: list[str] = []
    for entry in component.get("licenses", []) or []:
        if not isinstance(entry, dict):
            continue
        if "expression" in entry:
            licenses.append(str(entry["expression"]))
        license_obj = entry.get("license")
        if isinstance(license_obj, dict):
            value = license_obj.get("id") or license_obj.get("name")
            if value:
                licenses.append(str(value))
    return licenses


def parse_sbom(path: Path) -> tuple[dict[str, object], list[str]]:
    """Return (summary, structural violations)."""
    violations: list[str] = []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"format": "unknown", "component_count": 0, "licenses": []}, [
            f"SBOM is not readable JSON: {exc}"
        ]
    if not isinstance(data, dict):
        return {"format": "unknown", "component_count": 0, "licenses": []}, [
            "SBOM root must be a JSON object"
        ]

    if data.get("bomFormat") == "CycloneDX":
        if not data.get("specVersion"):
            violations.append("CycloneDX SBOM missing specVersion")
        components = data.get("components")
        if not isinstance(components, list):
            violations.append("CycloneDX SBOM missing components list")
            components = []
        licenses: list[str] = []
        for component in components:
            if isinstance(component, dict):
                if not component.get("name"):
                    violations.append("CycloneDX component missing name")
                licenses.extend(_cyclonedx_licenses(component))
        return {
            "format": "CycloneDX",
            "spec_version": data.get("specVersion"),
            "component_count": len(components),
            "licenses": sorted(set(licenses)),
        }, violations

    if "spdxVersion" in data or "SPDXID" in data:
        packages = data.get("packages")
        if not isinstance(packages, list):
            violations.append("SPDX SBOM missing packages list")
            packages = []
        licenses = []
        for package in packages:
            if isinstance(package, dict):
                if not package.get("name"):
                    violations.append("SPDX package missing name")
                for field in ("licenseConcluded", "licenseDeclared"):
                    value = package.get(field)
                    if value and value not in ("NOASSERTION", "NONE"):
                        licenses.append(str(value))
        return {
            "format": "SPDX",
            "spec_version": data.get("spdxVersion"),
            "component_count": len(packages),
            "licenses": sorted(set(licenses)),
        }, violations

    return {"format": "unknown", "component_count": 0, "licenses": []}, [
        "unrecognized SBOM format: expected CycloneDX (bomFormat) or SPDX (spdxVersion)"
    ]


def check_licenses(licenses: list[str], allowlist: list[str]) -> list[str]:
    if not allowlist:
        return []
    allowed = {item.strip().lower() for item in allowlist}
    violations = []
    for license_id in licenses:
        # Expressions like "MIT OR Apache-2.0": every named licence must be allowed.
        tokens = [
            token.strip("()")
            for token in license_id.replace("AND", " ").replace("OR", " ").split()
        ]
        for token in tokens:
            if token and token.lower() not in allowed:
                violations.append(f"licence not in allowlist: {token} (from {license_id})")
    return sorted(set(violations))


def run(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace).resolve()
    if not workspace.is_dir():
        print(f"::error::workspace is not a directory: {workspace}")
        return 2

    patterns = split_list(args.paths)
    if not patterns:
        print("::error::no artifact paths supplied")
        return 2

    violations: list[str] = []
    files, resolve_violations = resolve_files(workspace, patterns)
    violations.extend(resolve_violations)
    manifest = build_manifest(workspace, files)
    manifest_hash = hashlib.sha256(canonical_json(manifest).encode("utf-8")).hexdigest()

    if args.expected_manifest:
        expected_path = (workspace / args.expected_manifest).resolve()
        try:
            expected = load_expected_manifest(expected_path)
            violations.extend(check_expected(manifest, expected))
        except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
            violations.append(f"expected manifest unreadable: {exc}")

    sbom_summary: dict[str, object] = {"format": "none", "component_count": 0, "licenses": []}
    if args.sbom_path:
        sbom_path = (workspace / args.sbom_path).resolve()
        if not sbom_path.is_file():
            violations.append(f"SBOM not found: {args.sbom_path}")
        else:
            sbom_summary, sbom_violations = parse_sbom(sbom_path)
            violations.extend(sbom_violations)
            sbom_summary["path"] = args.sbom_path
            sbom_summary["sha256"] = sha256_file(sbom_path)
    elif args.require_sbom:
        violations.append("SBOM required but no sbom-path supplied")

    license_violations = check_licenses(
        list(sbom_summary.get("licenses", [])), split_list(args.license_allowlist)
    )
    if license_violations and args.fail_on_license_violation:
        violations.extend(license_violations)

    core = {
        "tool": "java1kind-release-evidence-gate",
        "version": VERSION,
        "manifest": manifest,
        "manifest_sha256": manifest_hash,
        "sbom": sbom_summary,
        "license_violations": license_violations,
        "violations": violations,
        "previous_evidence_sha256": args.previous_evidence_hash or None,
        "result": "fail" if violations else "pass",
    }
    evidence_hash = hashlib.sha256(canonical_json(core).encode("utf-8")).hexdigest()
    evidence = {**core, "evidence_sha256": evidence_hash}

    evidence_path = (workspace / args.evidence_output).resolve()
    evidence_path.parent.mkdir(parents=True, exist_ok=True)
    evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary_lines = [
        "## JAVA1KIND Release Evidence Gate",
        "",
        f"- Result: **{core['result']}**",
        f"- Files in manifest: {len(manifest)}",
        f"- Manifest SHA-256: `{manifest_hash}`",
        f"- SBOM: {sbom_summary['format']} "
        f"({sbom_summary['component_count']} components)",
        f"- Evidence SHA-256: `{evidence_hash}`",
    ]
    if violations:
        summary_lines += ["", "### Violations"] + [f"- {v}" for v in violations]
    summary = "\n".join(summary_lines) + "\n"
    print(summary)
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(summary)
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write(f"result={core['result']}\n")
            handle.write(f"file-count={len(manifest)}\n")
            handle.write(f"manifest-sha256={manifest_hash}\n")
            handle.write(f"evidence-sha256={evidence_hash}\n")
            handle.write(f"evidence-path={args.evidence_output}\n")
            handle.write(f"sbom-component-count={sbom_summary['component_count']}\n")

    for violation in violations:
        print(f"::error::{violation}")
    return 1 if violations else 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="JAVA1KIND Release Evidence Gate")
    parser.add_argument("--workspace", default=os.environ.get("GITHUB_WORKSPACE", "."))
    parser.add_argument("--paths", required=True, help="Newline/comma separated file globs")
    parser.add_argument("--sbom-path", default="")
    parser.add_argument("--require-sbom", action="store_true")
    parser.add_argument("--license-allowlist", default="")
    parser.add_argument("--fail-on-license-violation", action="store_true")
    parser.add_argument("--expected-manifest", default="")
    parser.add_argument("--evidence-output", default="release-evidence.json")
    parser.add_argument("--previous-evidence-hash", default="")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    return run(parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())

# Copyright © 2026 Devin B. Royal. All Rights Reserved.

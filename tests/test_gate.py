# Copyright © 2026 Devin B. Royal. All Rights Reserved.
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import gate  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"


class GateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / "dist").mkdir()
        (self.tmp / "dist" / "app.bin").write_bytes(b"release-bytes")
        (self.tmp / "dist" / "notes.txt").write_text("notes\n", encoding="utf-8")
        shutil.copy(FIXTURES / "cyclonedx.json", self.tmp / "sbom.json")
        shutil.copy(FIXTURES / "spdx.json", self.tmp / "spdx.json")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_gate(self, *extra):
        argv = ["--workspace", str(self.tmp), "--paths", "dist/**", *extra]
        return gate.main(argv)

    def evidence(self):
        return json.loads((self.tmp / "release-evidence.json").read_text(encoding="utf-8"))

    def test_pass_manifest_and_sbom(self):
        code = self.run_gate("--sbom-path", "sbom.json", "--license-allowlist", "MIT,Apache-2.0")
        self.assertEqual(code, 0)
        evidence = self.evidence()
        self.assertEqual(evidence["result"], "pass")
        self.assertEqual(len(evidence["manifest"]), 2)
        self.assertEqual(evidence["sbom"]["format"], "CycloneDX")
        self.assertEqual(evidence["sbom"]["component_count"], 2)
        expected = hashlib.sha256(b"release-bytes").hexdigest()
        self.assertIn(expected, [entry["sha256"] for entry in evidence["manifest"]])

    def test_manifest_is_deterministic(self):
        self.run_gate()
        first = self.evidence()["manifest_sha256"]
        self.run_gate()
        self.assertEqual(first, self.evidence()["manifest_sha256"])

    def test_expected_manifest_tamper_detected(self):
        self.run_gate()
        manifest = self.evidence()["manifest"]
        (self.tmp / "expected.json").write_text(
            json.dumps({"files": manifest}), encoding="utf-8"
        )
        self.assertEqual(self.run_gate("--expected-manifest", "expected.json"), 0)
        (self.tmp / "dist" / "app.bin").write_bytes(b"tampered")
        self.assertEqual(self.run_gate("--expected-manifest", "expected.json"), 1)
        self.assertTrue(
            any("hash mismatch" in v for v in self.evidence()["violations"])
        )

    def test_license_allowlist_blocks_gpl(self):
        code = self.run_gate(
            "--sbom-path", "spdx.json",
            "--license-allowlist", "MIT,Apache-2.0",
            "--fail-on-license-violation",
        )
        self.assertEqual(code, 1)
        self.assertTrue(self.evidence()["license_violations"])

    def test_license_violation_can_be_advisory(self):
        code = self.run_gate("--sbom-path", "spdx.json", "--license-allowlist", "MIT")
        self.assertEqual(code, 0)
        self.assertTrue(self.evidence()["license_violations"])

    def test_require_sbom(self):
        self.assertEqual(self.run_gate("--require-sbom"), 1)

    def test_unmatched_pattern_fails(self):
        code = gate.main(["--workspace", str(self.tmp), "--paths", "nope/**"])
        self.assertEqual(code, 1)

    def test_path_escape_refused(self):
        outside = self.tmp.parent / "outside-evidence-fixture.txt"
        outside.write_text("x", encoding="utf-8")
        try:
            code = gate.main(
                ["--workspace", str(self.tmp), "--paths", "../outside-evidence-fixture.txt"]
            )
            self.assertEqual(code, 1)
            self.assertTrue(
                any("escapes workspace" in v for v in self.evidence()["violations"])
            )
        finally:
            outside.unlink()

    def test_evidence_hash_chain(self):
        self.run_gate()
        first_hash = self.evidence()["evidence_sha256"]
        self.run_gate("--previous-evidence-hash", first_hash)
        evidence = self.evidence()
        self.assertEqual(evidence["previous_evidence_sha256"], first_hash)
        self.assertNotEqual(evidence["evidence_sha256"], first_hash)

    def test_invalid_sbom_format_fails(self):
        (self.tmp / "bad.json").write_text('{"hello": "world"}', encoding="utf-8")
        self.assertEqual(self.run_gate("--sbom-path", "bad.json"), 1)

    def test_github_outputs_written(self):
        output = self.tmp / "github-output.txt"
        summary = self.tmp / "github-summary.md"
        os.environ["GITHUB_OUTPUT"] = str(output)
        os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
        try:
            self.assertEqual(self.run_gate("--sbom-path", "sbom.json"), 0)
        finally:
            del os.environ["GITHUB_OUTPUT"], os.environ["GITHUB_STEP_SUMMARY"]
        self.assertIn("result=pass", output.read_text(encoding="utf-8"))
        self.assertIn("Release Evidence Gate", summary.read_text(encoding="utf-8"))

    def test_action_yml_structure(self):
        action = (Path(__file__).resolve().parents[1] / "action.yml").read_text(encoding="utf-8")
        for needle in ("name: JAVA1KIND Release Evidence Gate", "using: composite",
                       "icon: shield", "src/gate.py"):
            self.assertIn(needle, action)


if __name__ == "__main__":
    unittest.main()

# Copyright © 2026 Devin B. Royal. All Rights Reserved.

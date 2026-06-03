from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from agent_change_risk.cli import build_packet, main, parse_changed_files


SAMPLE_DIFF = """diff --git a/.github/workflows/deploy.yml b/.github/workflows/deploy.yml
index 1111111..2222222 100644
--- a/.github/workflows/deploy.yml
+++ b/.github/workflows/deploy.yml
@@ -1,2 +1,3 @@
 name: Deploy
+permissions: write-all
diff --git a/migrations/20260602_add_users.sql b/migrations/20260602_add_users.sql
new file mode 100644
--- /dev/null
+++ b/migrations/20260602_add_users.sql
@@ -0,0 +1,2 @@
+ALTER TABLE users ADD COLUMN plan TEXT;
diff --git a/src/auth.py b/src/auth.py
index 3333333..4444444 100644
--- a/src/auth.py
+++ b/src/auth.py
@@ -1 +1,2 @@
+TOKEN_NAME = "session"
"""


def write_proof_packet(
    directory: str,
    *,
    verdict: str = "complete",
    changed_files: list[str] | None = None,
    checks: list[dict[str, str]] | None = None,
    missing_evidence: list[str] | None = None,
) -> Path:
    path = Path(directory) / "proof-packet.json"
    payload = {
        "schema_version": "agent-proof-packet.v1",
        "title": "Deploy auth migration",
        "verdict": verdict,
        "changed_files": [
            {"path": file_path, "status": "modified", "additions": 1, "deletions": 0}
            for file_path in (
                changed_files
                or [
                    ".github/workflows/deploy.yml",
                    "migrations/20260602_add_users.sql",
                    "src/auth.py",
                ]
            )
        ],
        "checks": checks
        or [
            {"name": "agent-scope-guard", "status": "pass", "detail": "Declared scope matched the diff."},
            {"name": "agent-secret-sentinel", "status": "pass", "detail": "No secret candidates found."},
            {"name": "runbook-drift-check", "status": "pass", "detail": "Workflow docs stayed executable."},
            {"name": "agent-rollback-plan", "status": "pass", "detail": "Rollback packet exists."},
            {"name": "diff-to-eval", "status": "pass", "detail": "Eval case generated."},
            {"name": "agent-closeout-check", "status": "pass", "detail": "Closeout evidence is complete."},
            {"name": "verify-by-change", "status": "pass", "detail": "Change-aware checks passed."},
        ],
        "missing_evidence": missing_evidence or [],
        "open_questions": [],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


class ChangeRiskTests(unittest.TestCase):
    def test_parse_changed_files(self) -> None:
        files = parse_changed_files(SAMPLE_DIFF)

        self.assertEqual(len(files), 3)
        self.assertEqual(files[1].status, "added")

    def test_high_risk_packet_requires_gates(self) -> None:
        packet = build_packet(SAMPLE_DIFF, "Deploy auth migration")

        self.assertEqual(packet.risk_level, "high")
        self.assertIn("security", packet.risk_tags)
        self.assertIn("database", packet.risk_tags)
        self.assertTrue(any("agent-rollback-plan" in gate for gate in packet.required_gates))
        self.assertTrue(any("agent-secret-sentinel" in gate for gate in packet.required_gates))
        self.assertTrue(any("agent-ci-failure-packet" in gate for gate in packet.required_gates))
        self.assertTrue(any("diff-to-eval" in gate for gate in packet.required_gates))
        self.assertTrue(any("agent-closeout-check" in gate for gate in packet.required_gates))

    def test_cli_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.diff"
            path.write_text(SAMPLE_DIFF, encoding="utf-8")
            stream = StringIO()

            with redirect_stdout(stream):
                exit_code = main([str(path), "--title", "Deploy auth migration", "--format", "json"])

            payload = json.loads(stream.getvalue())

        self.assertEqual(exit_code, 0)
        self.assertEqual(payload["schema_version"], "agent-change-risk.v1")
        self.assertEqual(payload["risk_level"], "high")
        self.assertEqual(payload["proof_packets"], [])
        self.assertEqual(payload["gate_evidence"], [])

    def test_proof_packet_reports_gate_evidence_without_lowering_risk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proof_packet = write_proof_packet(tmp)
            packet = build_packet(SAMPLE_DIFF, "Deploy auth migration", [str(proof_packet)])

        self.assertEqual(packet.risk_level, "high")
        self.assertEqual(packet.proof_packets[0].status, "pass")
        evidence_by_gate = {evidence.gate: evidence for evidence in packet.gate_evidence}
        scope_gate = next(gate for gate in packet.required_gates if "agent-scope-guard" in gate)
        rollback_gate = next(gate for gate in packet.required_gates if "agent-rollback-plan" in gate)
        ci_gate = next(gate for gate in packet.required_gates if "agent-ci-failure-packet" in gate)
        self.assertEqual(evidence_by_gate[scope_gate].status, "evidence-found")
        self.assertEqual(evidence_by_gate[rollback_gate].status, "evidence-found")
        self.assertEqual(evidence_by_gate[ci_gate].status, "evidence-missing")

    def test_incomplete_proof_packet_fails_cli_even_when_risk_packet_renders(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            diff_path = Path(tmp) / "sample.diff"
            diff_path.write_text(SAMPLE_DIFF, encoding="utf-8")
            proof_packet = write_proof_packet(tmp, verdict="incomplete")
            stream = StringIO()

            with redirect_stdout(stream):
                exit_code = main(
                    [
                        str(diff_path),
                        "--title",
                        "Deploy auth migration",
                        "--proof-packet",
                        str(proof_packet),
                    ]
                )

        self.assertEqual(exit_code, 1)
        self.assertIn("proof packet", stream.getvalue().lower())

    def test_proof_packet_must_match_diff_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            diff_path = Path(tmp) / "sample.diff"
            diff_path.write_text(SAMPLE_DIFF, encoding="utf-8")
            proof_packet = write_proof_packet(tmp, changed_files=["src/auth.py"])
            stream = StringIO()

            with redirect_stdout(stream):
                exit_code = main(
                    [
                        str(diff_path),
                        "--title",
                        "Deploy auth migration",
                        "--proof-packet",
                        str(proof_packet),
                        "--format",
                        "json",
                    ]
                )
            payload = json.loads(stream.getvalue())

        self.assertEqual(exit_code, 1)
        self.assertEqual(payload["proof_packets"][0]["status"], "fail")
        self.assertTrue(
            any(issue["code"] == "proof_packet_diff_mismatch" for issue in payload["proof_packets"][0]["issues"])
        )

    def test_empty_diff_returns_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.diff"
            path.write_text("", encoding="utf-8")
            with redirect_stderr(StringIO()):
                exit_code = main([str(path), "--title", "Empty"])

        self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()

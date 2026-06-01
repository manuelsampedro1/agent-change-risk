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

    def test_empty_diff_returns_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.diff"
            path.write_text("", encoding="utf-8")
            with redirect_stderr(StringIO()):
                exit_code = main([str(path), "--title", "Empty"])

        self.assertEqual(exit_code, 2)


if __name__ == "__main__":
    unittest.main()

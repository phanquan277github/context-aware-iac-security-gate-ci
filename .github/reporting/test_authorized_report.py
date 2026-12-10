"""Exercise private report checks and optional full local Claude replay."""
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import export_authorized_report as report

COMMIT = "29cc1757fdc46c8bdf3a5cde951665b3a5e0b3d7"
CONTROL = "78bed482e9351a9dcd043f7fbed68e9c9149beff"
BASELINE = Path(os.environ.get("CI4_ACCEPTANCE_ROOT", "/nonexistent"))
PUBLIC = BASELINE / "history/reports/48579474926/attempt-1/record.json"


class AuthorizedTests(unittest.TestCase):
    def test_indexed_address_and_multiple_verified_filenames(self):
        first = dict(finding_id="a", resource="aws_subnet.public[0]", source_path="network.prod-v2.tf",
                     line_start=3, line_end=10)
        second = dict(first, finding_id="b", resource="aws_subnet.public[1]", source_path="01-network.tf")
        doc = dict(ranked_supported_findings=[first], unsupported_findings=[second])
        counts = {"network.prod-v2.tf": 10, "01-network.tf": 15}
        links = report.source_links(doc, COMMIT, counts)
        self.assertTrue(links["a"].endswith(f"/blob/{COMMIT}/terraform/network.prod-v2.tf#L3-L10"))
        self.assertTrue(links["b"].endswith(f"/blob/{COMMIT}/terraform/01-network.tf#L3-L10"))
        for mutation in (dict(source_path="../network.prod-v2.tf"), dict(source_path="/network.prod-v2.tf"),
                         dict(source_path="missing.tf"), dict(source_path="network.prod-v2.tf%2F.."),
                         dict(line_start=True), dict(line_end=11), dict(finding_id="b")):
            with self.subTest(mutation=mutation), self.assertRaises(ValueError):
                report.source_links(dict(doc, ranked_supported_findings=[dict(first, **mutation)]), COMMIT, counts)

    def test_local_symlinks_and_sidecars_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "verified"
            base.mkdir()
            link = root / "indirection"
            link.symlink_to(base, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, "Symlink or traversal"):
                report.local_path(link / "execution.json")
            with self.assertRaisesRegex(ValueError, "Symlink or traversal"):
                report.local_path(base / ".." / "execution.json")
            execution = base / "execution.json"
            execution.write_text("{}")
            sidecar = base / "execution.json.sha256"
            sidecar.symlink_to(execution)
            with self.assertRaisesRegex(ValueError, "Symlink or traversal"):
                report.checksummed(execution)
            sidecar.unlink()
            sidecar.write_text("unverified")
            with self.assertRaisesRegex(ValueError, "Incorrect checksum"):
                report.checksummed(execution)

    def test_refuses_export_from_ci_and_inside_worktree(self):
        checkout = HERE.parent.parent
        args = (Path("/missing/gate.json"), Path("/missing/execution.json"), checkout, checkout)
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}):
            with self.assertRaisesRegex(ValueError, "offline local use"):
                report.export(*args, checkout / "authorized.html")
        with self.assertRaisesRegex(ValueError, "outside Git worktrees"):
            report.export(*args, checkout / "authorized.html")

    def test_resource_address_and_scanner_title_are_escaped(self):
        row = dict(finding_id="a", resource="<script>malicious[1]</script>", source_path="network.tf",
                   check_name='<img src=x onerror="bad()">', check_id="CKV_AWS_99999", resource_type="aws_subnet",
                   classification="unsupported_rule", unsupported_reason="UNSUPPORTED_RULE", line_start=1, line_end=2)
        result = dict(ranked_supported_findings=[], unsupported_findings=[row], execution_status={})
        execution = dict(wrapper_status="REVIEW", wrapper_exit_code=10)
        private = report.html_report(execution, result, None, None, authorized_links={})
        public = report.html_report(execution, result, None, None, public_projection=True, authorized_links={})
        self.assertIn("&lt;script&gt;malicious[1]&lt;/script&gt;", private)
        self.assertIn("&lt;img src=x onerror=&quot;bad()&quot;&gt;", private)
        for html in (private, public):
            self.assertNotIn("<script>", html)
            self.assertNotIn("<img", html)
        self.assertNotIn("malicious", public)
        self.assertNotIn("network.tf", public)

    @unittest.skipUnless(PUBLIC.is_file(), "requires the local Claude Gate replay and public baseline")
    def test_claude_full_cli_and_public_parity(self):
        from generate_report import json_bytes
        from records import PRIVATE_FIELDS, PUBLIC_SCOPE, public_projection, record

        reference = json.loads(PUBLIC.read_bytes())
        execution = reference["execution"]
        raw = BASELINE / "gate.json"
        raw_bytes = raw.read_bytes()
        document = json.loads(raw_bytes)
        digest = report.gate.sha(raw_bytes)
        # A local replay has its own Gate digest. The public hosted artifact remains untouched.
        execution = dict(execution, gate_json_sha256=digest, gate_result_sha256=None, execution_origin="local_preview")
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            manifest = base / "execution.json"

            def write_execution(value):
                payload = json_bytes(value)
                manifest.write_bytes(payload)
                (base / "execution.json.sha256").write_text(report.gate.sha(payload) + "  execution.json\n")

            write_execution(execution)
            checkout = base / "source"
            checkout.mkdir()
            for argv in (("init",), ("fetch", "--quiet", "--no-tags", str(HERE.parent.parent), COMMIT, CONTROL),
                         ("checkout", "--quiet", "--detach", COMMIT)):
                subprocess.run(["git", "-C", str(checkout), *argv], check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE)
            dst = base / "authorized.html"
            command = [sys.executable, "-I", "-B", str(HERE / "export_authorized_report.py"),
                       "--gate", str(raw), "--execution", str(manifest), "--bundle", str(BASELINE / "bundle"),
                       "--source", str(checkout), "--output", str(dst)]
            env = dict(os.environ, GITHUB_ACTIONS="false")
            completed = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(stat.S_IMODE(dst.stat().st_mode), 0o600)
            html = dst.read_text()
            self.assertIn("Authorized Report", html)
            self.assertIn(f"/blob/{COMMIT}/terraform/claude.tf#L141-L153", html)
            self.assertIn("aws_subnet.public[0]", html)
            self.assertIn("aws_subnet.public[1]", html)
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            self.assertEqual(dst.read_text(), html)
            dst.unlink()
            write_execution(dict(execution, gate_json_sha256="0" * 64))
            rejected = subprocess.run(command, env=env, capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn("Gate JSON does not match", rejected.stderr)
            self.assertFalse(dst.exists())
            write_execution(dict(execution, scanned_commit_sha="0" * 40))
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            self.assertFalse(dst.exists())

        projected = public_projection(report.public_result(document, digest, reference["execution"]["context_provenance"]))
        attested = dict(reference["execution"], gate_json_sha256=digest)
        result = record(attested, projected, PUBLIC_SCOPE, reference["execution_digest"], reference["export_digest"])["result"]
        self.assertEqual(result["counts"], reference["result"]["counts"])
        self.assertEqual((result["gate_status"], result["gate_exit_code"]), ("REVIEW", 10))
        for group in ("ranked_supported_findings", "unsupported_findings"):
            keys = ("finding_id", "priority_score", "priority_rank_expected", "priority_tie_group_size")
            identity = lambda rows: sorted(tuple(row[key] for key in keys) for row in rows)
            self.assertEqual(identity(result[group]), identity(reference["result"][group]))
            for row in result[group]:
                self.assertIn(row["finding_id"], html)
                self.assertTrue(all(row[field] is None for field in PRIVATE_FIELDS))


if __name__ == "__main__":
    unittest.main()

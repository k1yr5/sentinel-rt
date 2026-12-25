import contextlib
import io
import json
import os
import shutil
import socket
import tempfile
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from sentinel import cli
from tests.support import RunningLab


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = cli.main(list(argv))
    return code, stdout.getvalue(), stderr.getvalue()


def write_scope(path, authorized_by="CLI Test Authorizer", targets=None, extra=None):
    data = {
        "targets": targets or ["http://127.0.0.1:9"],
        "exclude": [],
        "ports": [9],
        "rate_limit": 50,
        "max_threads": 2,
        "timeout": 1,
        "authorized_by": authorized_by,
        "engagement": "CLI unit test",
    }
    if extra:
        data.update(extra)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


class CLIDryRunAndGateTests(unittest.TestCase):
    def test_dry_run_makes_no_sockets_or_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scope_path = write_scope(
                tmp_path / "scope.json",
                targets=["http://unresolvable.invalid:8088"],
                extra={"ports": [8088]},
            )
            out_dir = tmp_path / "runs-out"

            def forbidden(*args, **kwargs):
                raise AssertionError("network call attempted during dry run")

            with mock.patch("socket.socket", side_effect=forbidden), mock.patch(
                "socket.create_connection", side_effect=forbidden
            ), mock.patch("socket.getaddrinfo", side_effect=forbidden), mock.patch(
                "sentinel.requester.socket.create_connection", side_effect=forbidden
            ), mock.patch("urllib.request.urlopen", side_effect=forbidden):
                code, out, err = run_cli(
                    ["run", "--scope", str(scope_path), "--out", str(out_dir), "--dry-run", "--json"]
                )
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertTrue(payload["dry_run"])
                self.assertEqual(payload["planner"], "rule")
                self.assertEqual(payload["planned_stages"], ["recon", "fingerprint", "checks", "prove", "report"])
                self.assertEqual(payload["endpoints_planned"], 1)
                self.assertEqual(payload["scope"]["authorized_by"], "CLI Test Authorizer")
                self.assertEqual(payload["scope"]["targets"], ["http://unresolvable.invalid:8088"])
                self.assertEqual(len(payload["adaptive_branches"]), 4)
                self.assertIn("no sockets were opened", payload["note"].lower())
                self.assertFalse(out_dir.exists())

                # LLM planner dry-run must not contact the LLM endpoint either.
                with mock.patch.dict(os.environ, {"SENTINEL_LLM_PROVIDER": "ollama"}, clear=False):
                    code, out, err = run_cli(
                        [
                            "run",
                            "--scope",
                            str(scope_path),
                            "--planner",
                            "llm",
                            "--out",
                            str(out_dir),
                            "--dry-run",
                            "--json",
                        ]
                    )
                self.assertEqual(code, 0, err)
                payload = json.loads(out)
                self.assertEqual(payload["planner"], "llm")
                self.assertIn("LLM planner will be consulted live", payload["note"])
                self.assertFalse(out_dir.exists())

                code, out, err = run_cli(["run", "--scope", str(scope_path), "--out", str(out_dir), "--dry-run"])
                self.assertEqual(code, 0, err)
                self.assertIn("Dry run | planner: rule", out)
                self.assertIn("Planned stages:", out)
                self.assertIn("Adaptive branches:", out)
                self.assertIn("Endpoints planned: 1", out)
                self.assertFalse(out_dir.exists())

    def test_authorization_gate_blocks_run_and_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "out"
            for label, value in (("missing", None), ("empty", ""), ("whitespace", "   ")):
                with self.subTest(label=label):
                    path = tmp_path / f"scope-{label}.json"
                    data = {"targets": ["http://127.0.0.1:9"], "ports": [9]}
                    if value is not None:
                        data["authorized_by"] = value
                    path.write_text(json.dumps(data), encoding="utf-8")
                    with mock.patch("socket.getaddrinfo", side_effect=AssertionError("no DNS before gate")):
                        for extra_args in ([], ["--dry-run"]):
                            code, out, err = run_cli(
                                ["run", "--scope", str(path), "--out", str(out_dir), "--json"] + extra_args
                            )
                            self.assertEqual(code, 2)
                            self.assertEqual(out, "")
                            self.assertIn("Authorization gate refused", err)
                            self.assertIn("authorized_by", err)
                            self.assertFalse(out_dir.exists())

    def test_missing_scope_file_and_bad_creds_are_clear_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, err = run_cli(["run", "--scope", str(Path(tmp) / "missing.json")])
            self.assertEqual(code, 2)
            self.assertIn("scope file not found", err)
            scope_path = write_scope(Path(tmp) / "scope.json")
            code, out, err = run_cli(["run", "--scope", str(scope_path), "--dry-run", "--creds", "nocolon"])
            self.assertEqual(code, 2)
            self.assertIn("USER:PASS", err)
            code, out, err = run_cli(["run", "--scope", str(scope_path), "--dry-run", "--creds", ":nouser"])
            self.assertEqual(code, 2)
            self.assertIn("username must not be empty", err)

    def test_checks_command_lists_plugins(self):
        code, out, err = run_cli(["checks"])
        self.assertEqual(code, 0, err)
        for plugin_id in (
            "missing-headers",
            "exposed-paths",
            "directory-listing",
            "banner-version-leak",
            "cors-wildcard-credentials",
            "tls-posture",
            "default-credentials",
            "exposed-dangerous-ports",
        ):
            self.assertIn(plugin_id, out)
        self.assertIn("web endpoints + --creds", out)
        code, out, err = run_cli(["checks", "--json"])
        self.assertEqual(code, 0, err)
        plugins = json.loads(out)
        self.assertEqual(len(plugins), 8)
        self.assertEqual({plugin["id"] for plugin in plugins}, {
            "missing-headers",
            "exposed-paths",
            "directory-listing",
            "banner-version-leak",
            "cors-wildcard-credentials",
            "tls-posture",
            "default-credentials",
            "exposed-dangerous-ports",
        })
        self.assertTrue(all("description" in plugin and "requires" in plugin for plugin in plugins))


class CLIRunShowVerifyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = RunningLab().start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def test_run_show_verify_cli_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scope_path = write_scope(
                tmp_path / "scope.json",
                targets=[f"http://127.0.0.1:{self.lab.port}"],
                extra={"ports": [self.lab.port]},
            )
            out_dir = tmp_path / "runs"
            code, out, err = run_cli(
                [
                    "run",
                    "--scope",
                    str(scope_path),
                    "--out",
                    str(out_dir),
                    "--creds",
                    "admin:admin",
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            self.assertEqual(result["findings_count"], 12)
            self.assertEqual(result["reproduced"], 12)
            self.assertEqual(result["evidence_failures"], 0)
            self.assertEqual(result["artifacts_hashed"], 18)
            run_id = result["run_id"]
            run_dir = Path(result["run_dir"])
            self.assertTrue((run_dir / "report.md").is_file())

            code, out, err = run_cli(["verify", run_id, "--out", str(out_dir)])
            self.assertEqual(code, 0, err)
            self.assertIn("OK: 18 artifacts verified", out)
            code, out, err = run_cli(["verify", str(run_dir)])
            self.assertEqual(code, 0, err)
            self.assertIn("OK: 18 artifacts verified", out)

            code, out, err = run_cli(["show", run_id, "--out", str(out_dir)])
            self.assertEqual(code, 0, err)
            self.assertIn(f"Run: {run_id}", out)
            self.assertIn("Summary: 12 finding(s), risk Critical", out)
            self.assertIn("F-012", out)
            self.assertIn("Default credentials accepted for user 'admin'", out)
            self.assertIn("reproduced: True", out)

            code, out, err = run_cli(["show", run_id, "--out", str(out_dir), "--json"])
            self.assertEqual(code, 0, err)
            report = json.loads(out)
            self.assertEqual(report["schema"], "sentinel-rt/report/v1")
            self.assertEqual(len(report["findings"]), 12)

            code, out, err = run_cli(["show", "no-such-run", "--out", str(out_dir)])
            self.assertEqual(code, 2)
            self.assertIn("report not found", err)

            # Verify must fail with exit code 1 after tampering.
            tampered = tmp_path / "tampered-run"
            shutil.copytree(run_dir, tampered)
            with open(tampered / "evidence" / "F-006.json", "a", encoding="utf-8") as handle:
                handle.write("\n")
            code, out, err = run_cli(["verify", str(tampered)])
            self.assertEqual(code, 1)
            self.assertIn("FAILED", err)
            self.assertIn("hash mismatch: evidence/F-006.json", err)
            code, out, err = run_cli(["verify", str(tampered), "--json"])
            self.assertEqual(code, 1)
            payload = json.loads(out)
            self.assertFalse(payload["ok"])
            self.assertTrue(payload["issues"])

    def test_scan_cli_quick_scope(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "runs"
            code, out, err = run_cli(
                [
                    "scan",
                    f"http://127.0.0.1:{self.lab.port}",
                    "--out",
                    str(out_dir),
                    "--json",
                ]
            )
            self.assertEqual(code, 0, err)
            result = json.loads(out)
            self.assertEqual(result["findings_count"], 11)
            self.assertEqual(result["reproduced"], 11)
            self.assertEqual(result["scope_file"], None)
            self.assertIn("quick scan", result["authorized_by"].lower())
            self.assertEqual(result["artifacts_hashed"], 17)
            self.assertTrue(Path(result["run_dir"], "manifest.json").is_file())

            code, out, err = run_cli(["scan", "127.0.0.1", "--ports", "notaport", "--out", str(out_dir)])
            self.assertEqual(code, 2)
            self.assertIn("invalid port", err)


class CLILabLifecycleTests(unittest.TestCase):
    def test_lab_up_status_scan_down(self):
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.bind(("127.0.0.1", 0))
        port = holder.getsockname()[1]
        holder.close()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env = {"SENTINEL_LAB_STATE": str(tmp_path / "lab-state")}
            runs_dir = tmp_path / "runs"
            with mock.patch.dict(os.environ, env, clear=False):
                try:
                    code, out, err = run_cli(["lab", "status"])
                    self.assertEqual(code, 1)
                    self.assertIn("not running", out.lower())

                    code, out, err = run_cli(["lab", "up", "--port", str(port)])
                    self.assertEqual(code, 0, err)
                    self.assertIn(f"http://127.0.0.1:{port}", out)
                    self.assertIn("Lab started", out)

                    code, out, err = run_cli(["lab", "up", "--port", str(port)])
                    self.assertEqual(code, 0, err)
                    self.assertIn("already running", out)

                    code, out, err = run_cli(["lab", "status"])
                    self.assertEqual(code, 0, err)
                    self.assertIn("Lab running", out)
                    self.assertIn(f"http://127.0.0.1:{port}", out)

                    with urllib.request.urlopen(f"http://127.0.0.1:{port}/.git/config", timeout=5) as resp:
                        self.assertEqual(resp.status, 200)
                        self.assertIn("SentinelLab", resp.headers.get("Server", ""))
                        self.assertIn(b"[core]", resp.read())

                    code, out, err = run_cli(
                        [
                            "scan",
                            "127.0.0.1",
                            "--ports",
                            str(port),
                            "--creds",
                            "admin:admin",
                            "--out",
                            str(runs_dir),
                            "--json",
                        ]
                    )
                    self.assertEqual(code, 0, err)
                    result = json.loads(out)
                    self.assertEqual(result["findings_count"], 12)
                    self.assertEqual(result["reproduced"], 12)
                    self.assertEqual(result["evidence_failures"], 0)
                    self.assertEqual(result["requests_denied"], 0)
                    self.assertEqual(
                        [item["stage"] for item in result["planner_decisions"]],
                        ["recon", "fingerprint", "checks", "prove", "report"],
                    )
                    code, out, err = run_cli(["verify", result["run_id"], "--out", str(runs_dir)])
                    self.assertEqual(code, 0, err)
                    self.assertIn("OK: 18 artifacts verified", out)
                    code, out, err = run_cli(["show", result["run_id"], "--out", str(runs_dir)])
                    self.assertEqual(code, 0, err)
                    self.assertIn("Default credentials accepted", out)
                finally:
                    code, out, err = run_cli(["lab", "down"])
                self.assertEqual(code, 0, err)
                self.assertIn("Lab stopped", out)
                code, out, err = run_cli(["lab", "status"])
                self.assertEqual(code, 1)
                self.assertIn("not running", out.lower())
                code, out, err = run_cli(["lab", "down"])
                self.assertEqual(code, 0)
                self.assertIn("No lab is running", out)


if __name__ == "__main__":
    unittest.main()

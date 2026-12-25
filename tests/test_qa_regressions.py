"""Regression tests for the T10-3 adversarial QA findings (scope, lab, edge cases)."""

import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from sentinel import cli, labctl
from sentinel.checks import paths as paths_module
from sentinel.planners import LLMConfig, PlannerError
from sentinel.requester import Requester, TokenBucket
from sentinel.runner import Runner
from sentinel.scope import (
    OutOfScopeError,
    Scope,
    ScopeError,
    parse_scope_text,
)
from sentinel.util import sha256_file
from tests.support import RunningLab, scope_dict_for


def run_cli(argv):
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = cli.main(list(argv))
    return code, stdout.getvalue(), stderr.getvalue()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class NonFiniteNumericTests(unittest.TestCase):
    def test_direct_scope_rejects_non_finite_rate_and_timeout(self):
        for field in ("rate_limit", "timeout"):
            for bad in (float("nan"), float("inf"), float("-inf")):
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(ScopeError) as ctx:
                        Scope({"targets": ["127.0.0.1"], "authorized_by": "x", field: bad})
                    self.assertIn("finite", str(ctx.exception))

    def test_raw_json_non_finite_rejected_before_run_directory_or_socket(self):
        payloads = [
            '{"targets":["127.0.0.1"],"rate_limit":NaN,"authorized_by":"x"}',
            '{"targets":["127.0.0.1"],"rate_limit":Infinity,"authorized_by":"x"}',
            '{"targets":["127.0.0.1"],"rate_limit":1e999,"authorized_by":"x"}',
            '{"targets":["127.0.0.1"],"timeout":NaN,"authorized_by":"x"}',
            '{"targets":["127.0.0.1"],"timeout":Infinity,"authorized_by":"x"}',
            '{"targets":["127.0.0.1"],"timeout":1e999,"authorized_by":"x"}',
        ]
        for raw in payloads:
            with self.subTest(raw=raw):
                with self.assertRaises(ScopeError):
                    # Direct construction rejects; parse_scope_text stays lossless.
                    Scope(parse_scope_text(raw)).validate_for_run()

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scope_path = tmp_path / "inf.json"
            scope_path.write_text(
                '{"targets":["http://127.0.0.1:9"],"ports":[9],"rate_limit":1e999,'
                '"timeout":1e999,"authorized_by":"x"}',
                encoding="utf-8",
            )
            out = tmp_path / "out"
            code, stdout, stderr = run_cli(
                ["run", "--scope", str(scope_path), "--dry-run", "--out", str(out)]
            )
            self.assertEqual(code, 2)
            self.assertIn("finite", stderr)
            self.assertFalse(out.exists())

            # from_file defers field validation to validate_for_run so the gate
            # refuses before a run directory, audit log or socket is created.
            scope = Scope.from_file(scope_path)
            with self.assertRaises(ScopeError):
                scope.validate_for_run()
            with self.assertRaises(ValueError):
                Requester(scope)
            with mock.patch("socket.create_connection", side_effect=AssertionError("socket opened")):
                with self.assertRaises(ScopeError):
                    Runner(scope, out_dir=out).run()
            # No run directory or audit log was created.
            self.assertFalse(out.exists() and any(out.iterdir()))

    def test_nan_timeout_rejected_for_runner_and_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scope_path = tmp_path / "nan.json"
            scope_path.write_text(
                '{"targets":["http://127.0.0.1:9"],"ports":[9],"timeout":NaN,"authorized_by":"x"}',
                encoding="utf-8",
            )
            out = tmp_path / "out"
            code, stdout, stderr = run_cli(
                ["run", "--scope", str(scope_path), "--dry-run", "--out", str(out)]
            )
            self.assertEqual(code, 2)
            self.assertIn("finite", stderr)
            self.assertFalse(out.exists())
            scope = Scope.from_file(scope_path)
            with self.assertRaises(ScopeError):
                Runner(scope, out_dir=out).run()
            self.assertFalse(any(out.iterdir()))

    def test_llm_timeout_rejects_non_finite_values(self):
        for raw in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(raw=raw):
                with self.assertRaises(PlannerError) as ctx:
                    LLMConfig.from_env(
                        {"SENTINEL_LLM_PROVIDER": "ollama", "SENTINEL_LLM_TIMEOUT": raw}
                    )
                self.assertIn("finite", str(ctx.exception))
        self.assertEqual(
            LLMConfig.from_env(
                {"SENTINEL_LLM_PROVIDER": "ollama", "SENTINEL_LLM_TIMEOUT": "0.4"}
            ).timeout,
            0.4,
        )

    def test_requester_guard_rejects_non_finite_scope_values(self):
        bucket = TokenBucket(float("inf"))  # direct library construction stays permissive
        bucket.acquire()
        scope = Scope({"targets": ["127.0.0.1"], "authorized_by": "x", "rate_limit": 2})
        requester = Requester(scope)
        self.assertEqual(requester.limiter.rate, 2.0)
        with self.assertRaises(ValueError):
            Requester(scope, timeout=float("inf"))
        with self.assertRaises(ValueError):
            Requester(scope, banner_timeout=float("nan"))


class InvisibleAuthorizationTests(unittest.TestCase):
    def test_invisible_only_authorized_by_refused(self):
        invisibles = ["\u200b", "\ufeff", "\u2060", "\u200d", "\u200c", "\u3164", "\u180e", "\u200b \u200b"]
        for value in invisibles:
            with self.subTest(value=repr(value)):
                scope = Scope({"targets": ["127.0.0.1"], "ports": [80], "authorized_by": value})
                with self.assertRaises(ScopeError) as ctx:
                    scope.validate_for_run()
                self.assertIn("Authorization gate refused", str(ctx.exception))

    def test_visible_authorization_still_passes(self):
        for value in ("Jane Doe", "SOC-42", "A\u200b", "\u4f5c\u8005 \u7530\u4e2d"):
            with self.subTest(value=repr(value)):
                Scope(
                    {"targets": ["127.0.0.1"], "ports": [80], "authorized_by": value}
                ).validate_for_run()

    def test_cli_refuses_invisible_authorization_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scope_path = tmp_path / "zwsp.json"
            write_json(
                scope_path,
                {"targets": ["127.0.0.1"], "ports": [80], "authorized_by": "\u200b"},
            )
            out = tmp_path / "out"
            code, stdout, stderr = run_cli(
                ["run", "--scope", str(scope_path), "--dry-run", "--out", str(out)]
            )
            self.assertEqual(code, 2)
            self.assertIn("Authorization gate refused", stderr)
            self.assertFalse(out.exists())


class MalformedScopeFilesTests(unittest.TestCase):
    def _assert_clean_rejection(self, path, out):
        with self.assertRaises(ScopeError):
            Scope.from_file(path)
        code, stdout, stderr = run_cli(
            ["run", "--scope", str(path), "--dry-run", "--out", str(out)]
        )
        self.assertEqual(code, 2, stderr)
        self.assertIn("Error:", stderr)
        self.assertNotIn("UnicodeDecodeError", stderr)
        self.assertNotIn("RecursionError", stderr)
        self.assertNotIn("DecodeError", stderr)
        self.assertFalse(out.exists())

    def test_invalid_utf8_and_deep_json_yaml_are_wrapped(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out = tmp_path / "out"

            bad_utf8 = tmp_path / "bad-utf8.json"
            bad_utf8.write_bytes(b'{"targets":["127.0.0.1"],"authorized_by":"\xff\xfe"}')
            self._assert_clean_rejection(bad_utf8, out)

            deep_json = tmp_path / "deep.json"
            deep_json.write_text(
                '{"targets":["127.0.0.1"],"authorized_by":"x","engagement":'
                + "[" * 20000
                + "]" * 20000
                + "}",
                encoding="utf-8",
            )
            self._assert_clean_rejection(deep_json, out)

            deep_yaml = tmp_path / "deep.yaml"
            deep_yaml.write_text(
                "targets:\n  - 127.0.0.1\nauthorized_by: x\nengagement: "
                + "[" * 20000
                + "]" * 20000
                + "\n",
                encoding="utf-8",
            )
            self._assert_clean_rejection(deep_yaml, out)

            directory = tmp_path / "a-directory"
            directory.mkdir()
            with self.assertRaises(ScopeError):
                Scope.from_file(directory)


class InvalidUrlPathTests(unittest.TestCase):
    BAD_TARGETS = [
        "http://127.0.0.1:8088/bad path",
        "http://127.0.0.1:8088//evil",
        "http://127.0.0.1:8088/x\x01y",
        "http://127.0.0.1:8088/a\tb",
        "http://127.0.0.1:8088/a\nb",
        "http://127.0.0.1:8088/a\u00a0b",
    ]

    def test_malformed_url_paths_rejected_at_scope_validation(self):
        for target in self.BAD_TARGETS:
            with self.subTest(target=repr(target)):
                with self.assertRaises(ScopeError):
                    Scope({"targets": [target], "ports": [8088], "authorized_by": "x"})

    def test_cli_rejects_malformed_url_path_before_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out = tmp_path / "out"
            for index, target in enumerate(self.BAD_TARGETS):
                scope_path = tmp_path / f"scope-{index}.json"
                write_json(scope_path, {"targets": [target], "ports": [8088], "authorized_by": "x"})
                code, stdout, stderr = run_cli(
                    ["run", "--scope", str(scope_path), "--dry-run", "--out", str(out)]
                )
                self.assertEqual(code, 2, (target, stderr))
                self.assertFalse(out.exists())

    def test_valid_url_paths_still_accepted(self):
        for target in (
            "http://127.0.0.1:8088/",
            "http://127.0.0.1:8088/app",
            "http://127.0.0.1:8088/app/v1?x=1",
            "http://127.0.0.1:8088/a%20b",
        ):
            with self.subTest(target=target):
                scope = Scope({"targets": [target], "ports": [8088], "authorized_by": "x"})
                scope.validate_for_run()
                self.assertEqual(len(scope.endpoints()), 1)

    def test_fingerprint_contains_scope_refusals(self):
        from sentinel.stages import fingerprint

        with tempfile.TemporaryDirectory() as tmp:
            from sentinel.audit import AuditLog

            scope = Scope(scope_dict_for(http_port=9))
            log = AuditLog()
            req = Requester(scope, log)
            with mock.patch.object(
                req,
                "request",
                side_effect=OutOfScopeError("127.0.0.1", 9, "refused URL: malformed path"),
            ):
                attempt, error, response = fingerprint._attempt(req, "http", "127.0.0.1", 9, "/")
            self.assertIsNone(attempt)
            self.assertIsNone(response)
            self.assertIn("refused", error)


class WordlistAndCredsEndpointTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = RunningLab().start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def _bundled_admin_entry(self):
        entries = json.loads(
            (Path(__file__).resolve().parents[1] / "sentinel" / "data" / "paths.json").read_text(
                encoding="utf-8"
            )
        )
        return next(entry for entry in entries if entry["path"] == "/admin")

    def test_malformed_wordlist_entries_are_logged_and_skipped(self):
        admin = dict(self._bundled_admin_entry())
        entries = [
            admin,
            dict(admin, path="/admin panel"),
            dict(admin, path="/x\r\nX-Injected: 1"),
            dict(admin, path="//evil.example/x"),
            {"path": 123, "vector": admin["vector"]},
            dict(admin, path="/bad-vector", vector="not-a-cvss-vector"),
            "not-an-object",
            {"title": "missing path"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            wordlist_path = tmp_path / "wordlist.json"
            wordlist_path.write_text(json.dumps(entries), encoding="utf-8")
            with mock.patch.object(paths_module, "_WORDLIST", wordlist_path):
                scope = Scope(scope_dict_for(http_port=self.lab.port))
                result = Runner(scope, out_dir=tmp_path / "runs").run()
            run_dir = Path(result["run_dir"])
            self.assertTrue((run_dir / "report.json").is_file())
            self.assertEqual(result["reproduced"], result["findings_count"])
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            self.assertTrue(any(f["target"].endswith("/admin") for f in report["findings"]))
            self.assertFalse(any(f["target"].endswith("/bad-vector") for f in report["findings"]))
            self.assertEqual(
                [f["title"] for f in report["findings"] if f["plugin"] == "exposed-paths"],
                ["Administrative interface publicly reachable"],
            )
            denied = [entry for entry in report["audit_log"] if entry["decision"] == "denied"]
            self.assertEqual(len(denied), 3)
            errors = " | ".join(entry.get("error") or "" for entry in denied)
            self.assertIn("URL path contains whitespace or control characters", errors)
            self.assertIn("URL contains control characters", errors)
            self.assertIn("URL path must not begin with '//'", errors)
            from sentinel.evidence import verify_run

            self.assertTrue(verify_run(run_dir)["ok"])

    def test_corrupt_wordlist_file_degrades_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bad_wordlist = tmp_path / "wordlist.json"
            bad_wordlist.write_text("{this is not json", encoding="utf-8")
            with mock.patch.object(paths_module, "_WORDLIST", bad_wordlist):
                scope = Scope(scope_dict_for(http_port=self.lab.port))
                result = Runner(scope, out_dir=tmp_path / "runs").run()
            self.assertEqual(result["findings_count"], 8)
            self.assertEqual(result["reproduced"], 8)
            run_dir = Path(result["run_dir"])
            from sentinel.evidence import verify_run

            self.assertTrue(verify_run(run_dir)["ok"])

    def test_malformed_creds_endpoint_rejected_before_any_request(self):
        bad_endpoints = [
            "/api/login bad",
            "//evil.example/x",
            "/api/\r\nX-Injected: 1",
            "http://evil.example/api/login",
            "/x\x01y",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            scope_path = write_json(
                tmp_path / "scope.json",
                {
                    "targets": [f"http://127.0.0.1:{self.lab.port}"],
                    "ports": [self.lab.port],
                    "rate_limit": 100,
                    "timeout": 1,
                    "authorized_by": "QA Regression",
                },
            )
            for index, endpoint in enumerate(bad_endpoints):
                with self.subTest(endpoint=repr(endpoint)):
                    out = tmp_path / f"out-{index}"
                    code, stdout, stderr = run_cli(
                        [
                            "run",
                            "--scope",
                            str(scope_path),
                            "--out",
                            str(out),
                            "--creds",
                            "admin:admin",
                            "--creds-endpoint",
                            endpoint,
                        ]
                    )
                    self.assertEqual(code, 2, stderr)
                    self.assertIn("--creds-endpoint", stderr)
                    self.assertFalse(out.exists())
                    scope = Scope(scope_dict_for(http_port=self.lab.port))
                    with self.assertRaises(ScopeError):
                        Runner(scope, out_dir=out, creds_endpoint=endpoint)
            # Relative paths are still normalised to an absolute path.
            scope = Scope(scope_dict_for(http_port=self.lab.port))
            runner = Runner(scope, out_dir=tmp_path / "unused", creds_endpoint="api/login")
            self.assertEqual(runner.creds_endpoint, "/api/login")


class LabHardeningTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.env_patch = mock.patch.dict(
            os.environ, {"SENTINEL_LAB_STATE": str(self.tmp_path / "state")}, clear=False
        )
        self.env_patch.start()

    def tearDown(self):
        try:
            if labctl._read_state() is not None:
                labctl.lab_down()
        finally:
            self.env_patch.stop()
            self._tmp.cleanup()

    def test_wildcard_listener_detected_and_lab_up_refuses(self):
        wildcard = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        wildcard.bind(("0.0.0.0", 0))
        wildcard.listen(8)
        port = int(wildcard.getsockname()[1])
        try:
            self.assertFalse(labctl._port_available(port))
            with self.assertRaises(labctl.LabError) as ctx:
                labctl.lab_up(port=port)
            self.assertIn("already in use", str(ctx.exception))
            self.assertFalse(labctl._state_file().exists())
        finally:
            wildcard.close()

    def test_loopback_listener_and_free_port_detection(self):
        port = free_port()
        self.assertTrue(labctl._port_available(port))
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", port))
        listener.listen(1)
        try:
            self.assertFalse(labctl._port_available(port))
        finally:
            listener.close()

    def test_malformed_state_is_reported_and_cleared(self):
        cases = [
            {"pid": "not-a-pid", "port": free_port(), "tls_port": 0},
            {"pid": 999999, "port": "not-a-port", "tls_port": 0},
            {"pid": None, "port": free_port(), "tls_port": 0},
            {"pid": 0, "port": free_port(), "tls_port": 0},
            {"pid": 1234, "port": free_port(), "tls_port": "bad"},
            {"pid": True, "port": free_port(), "tls_port": 0},
            {"foo": 1},
        ]
        for state in cases:
            with self.subTest(state=state):
                write_json(labctl._state_file(), state)
                status = labctl.lab_status()
                self.assertFalse(status["running"])
                self.assertIn("not running", status["message"].lower())
                down = labctl.lab_down()
                self.assertFalse(down["stopped"])
                self.assertIn("No lab is running", down["message"])
                self.assertFalse(labctl._state_file().exists())

    def test_corrupt_json_state_cleared(self):
        labctl._state_file().write_text("{not json", encoding="utf-8")
        self.assertEqual(labctl.lab_status()["message"], "Lab is not running.")
        result = labctl.lab_down()
        self.assertFalse(result["stopped"])
        self.assertIn("No lab is running", result["message"])
        self.assertFalse(labctl._state_file().exists())

    def test_concurrent_lab_up_uses_single_server_and_down_frees_port(self):
        port = free_port()
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(labctl.lab_up, port) for _ in range(2)]
                results = [future.result(timeout=30) for future in futures]
            statuses = sorted(result["status"] for result in results)
            self.assertEqual(statuses, ["already_running", "started"])
            pids = {result["pid"] for result in results}
            self.assertEqual(len(pids), 1)
            pid = next(iter(pids))
            self.assertTrue(labctl._pid_alive(pid))
            state = json.loads(labctl._state_file().read_text(encoding="utf-8"))
            self.assertEqual(state["pid"], pid)
            self.assertEqual(state["port"], port)
            self.assertTrue(labctl.lab_status()["running"])

            down = labctl.lab_down()
            self.assertTrue(down["stopped"])
            self.assertEqual(down["message"], "Lab stopped.")
            self.assertFalse(labctl._state_file().exists())
            self.assertFalse(labctl._pid_alive(pid))
            self.assertFalse(labctl._probe_http(port, timeout=0.2))
            self.assertTrue(labctl._port_available(port))
        finally:
            if labctl._state_file().exists():
                try:
                    labctl.lab_down()
                except Exception:
                    pass

    def test_lab_up_recovers_after_corrupt_state(self):
        labctl._state_file().write_text("{broken", encoding="utf-8")
        port = free_port()
        try:
            result = labctl.lab_up(port=port)
            self.assertEqual(result["status"], "started")
            self.assertTrue(labctl.lab_status()["running"])
            self.assertTrue(labctl.lab_down()["stopped"])
            self.assertTrue(labctl._port_available(port))
        finally:
            if labctl._state_file().exists():
                try:
                    labctl.lab_down()
                except Exception:
                    pass

    def test_orphan_listener_from_recorded_state_is_swept_on_down(self):
        # Simulate an interrupted legacy start: state points at a dead PID while
        # a real SentinelLab process still owns the recorded port.
        if os.name != "nt" and not (shutil.which("lsof") or shutil.which("ss")):
            self.skipTest("no listener-process discovery tool available on this platform")
        script = Path(__file__).resolve().parents[1] / "examples" / "lab" / "server.py"
        port = free_port()
        proc = subprocess.Popen(
            [sys.executable, "-u", str(script), "--host", "127.0.0.1", "--port", str(port)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 8.0
            while time.monotonic() < deadline and not labctl._probe_http(port, timeout=0.2):
                if proc.poll() is not None:
                    self.fail(f"orphan lab server exited early with {proc.returncode}")
                time.sleep(0.1)
            self.assertTrue(labctl._probe_http(port, timeout=0.3))
            write_json(
                labctl._state_file(),
                {"pid": 999999, "port": port, "tls_port": 0, "http_url": f"http://127.0.0.1:{port}"},
            )
            down = labctl.lab_down()
            self.assertTrue(down["stopped"])
            self.assertIn("killed_orphans", down)
            self.assertIn(proc.pid, down["killed_orphans"])
            self.assertFalse(labctl._state_file().exists())
            self.assertFalse(labctl._probe_http(port, timeout=0.2))
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                labctl._terminate(proc.pid)
                try:
                    proc.wait(timeout=5)
                except Exception:
                    pass
            if labctl._state_file().exists():
                try:
                    labctl.lab_down()
                except Exception:
                    pass


if __name__ == "__main__":
    unittest.main()

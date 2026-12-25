import json
import re
import shutil
import socket
import tempfile
import unittest
from pathlib import Path

from sentinel.cvss import score_vector
from sentinel.evidence import verify_run
from sentinel.planners import LLMPlanner, RulePlanner
from sentinel.runner import Runner
from sentinel.scope import Scope
from sentinel.util import sha256_file
from tests.support import RunningLab, scope_dict_for


class ConstantInvalidClient:
    def __init__(self, text="this is not JSON"):
        self.text = text
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        return self.text


class AllowedStageClient:
    """Fake LLM that reads allowed_stages from the prompt and answers validly."""

    def __init__(self):
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        match = re.search(r"allowed_stages \(pick exactly one\): (\[.*?\])\n", user)
        stages = json.loads(match.group(1))
        return json.dumps(
            {
                "action": "run_stage",
                "stage": stages[0],
                "target": None,
                "reason": f"LLM selected the allowed stage {stages[0]}.",
            }
        )


class FullPipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = RunningLab(tls=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def run_http(self, out_dir, creds=(("admin", "admin"),), planner=None, planner_name="rule", **scope_overrides):
        data = scope_dict_for(http_port=self.lab.port)
        data.update(scope_overrides)
        scope = Scope(data)
        runner = Runner(
            scope,
            out_dir=out_dir,
            planner=planner,
            planner_name=planner_name,
            scope_display="unit-test-scope.json",
            creds=list(creds),
        )
        return runner.run()

    def test_full_http_run_report_evidence_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_http(tmp)
            run_dir = Path(result["run_dir"])
            self.assertTrue(run_dir.is_dir())
            self.assertEqual(result["run_id"], run_dir.name)
            self.assertEqual(result["findings_count"], 12)
            self.assertEqual(
                result["by_severity"],
                {"critical": 1, "high": 1, "medium": 7, "low": 3, "none": 0},
            )
            self.assertEqual(result["reproduced"], 12)
            self.assertEqual(result["evidence_failures"], 0)
            self.assertEqual(result["requests_denied"], 0)
            self.assertGreaterEqual(result["requests_total"], 35)
            self.assertEqual(result["planner"], "rule")
            self.assertEqual(result["artifacts_hashed"], 18)

            # Planner decision log: deterministic, adaptive full sequence for this lab.
            decisions = result["planner_decisions"]
            self.assertEqual(
                [item["stage"] for item in decisions],
                ["recon", "fingerprint", "checks", "prove", "report"],
            )
            self.assertTrue(all(item["source"] == "rule" for item in decisions))
            self.assertTrue(all(item["planner"] == "rule" for item in decisions))
            self.assertTrue(all(item["target"] is None for item in decisions))
            self.assertTrue(all(item["reason"] for item in decisions))
            self.assertEqual([item["step"] for item in decisions], [1, 2, 3, 4, 5])

            expected_files = [
                "report.md",
                "report.json",
                "findings.json",
                "audit.json",
                "audit.jsonl",
                "run.json",
                "manifest.json",
            ]
            for name in expected_files:
                self.assertTrue((run_dir / name).is_file(), name)
            evidence_files = sorted((run_dir / "evidence").glob("*.json"))
            self.assertEqual(len(evidence_files), 12)
            self.assertEqual([path.stem for path in evidence_files], [f"F-{i:03d}" for i in range(1, 13)])

            manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "sentinel-rt/manifest/v1")
            self.assertEqual(manifest["algorithm"], "sha256")
            self.assertEqual(manifest["run_id"], result["run_id"])
            self.assertEqual(manifest["findings_count"], 12)
            self.assertEqual(len(manifest["artifacts"]), 18)
            artifact_paths = {item["path"] for item in manifest["artifacts"]}
            self.assertNotIn("manifest.json", artifact_paths)
            self.assertIn("evidence/F-012.json", artifact_paths)
            self.assertEqual(len(manifest["evidence"]), 12)
            for artifact in manifest["artifacts"]:
                path = run_dir / artifact["path"]
                self.assertTrue(path.is_file(), artifact["path"])
                self.assertEqual(sha256_file(path), artifact["sha256"], artifact["path"])
                self.assertEqual(path.stat().st_size, artifact["bytes"], artifact["path"])
            for entry in manifest["evidence"]:
                self.assertTrue(entry["reproduced"], entry["id"])
                self.assertEqual(entry["sha256"], sha256_file(run_dir / entry["path"]))
                self.assertIn(entry["path"], artifact_paths)

            verification = verify_run(run_dir)
            self.assertTrue(verification["ok"], verification["issues"])
            self.assertEqual(verification["checked"], 18)
            self.assertEqual(verification["issues"], [])

            # report.json
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["schema"], "sentinel-rt/report/v1")
            self.assertEqual(report["tool"]["name"], "sentinel-rt")
            self.assertEqual(report["run"]["id"], result["run_id"])
            self.assertEqual(report["run"]["planner"], "rule")
            self.assertEqual(report["run"]["scope_file"], "unit-test-scope.json")
            summary = report["summary"]
            self.assertEqual(summary["findings_total"], 12)
            self.assertEqual(summary["by_severity"], result["by_severity"])
            self.assertEqual(summary["reproduced"], 12)
            self.assertEqual(summary["evidence_failures"], 0)
            self.assertEqual(summary["risk_rating"], "Critical")
            self.assertEqual(summary["max_cvss"], 9.8)
            self.assertEqual(summary["requests_total"], result["requests_total"])
            self.assertEqual(summary["requests_denied"], 0)
            self.assertEqual(summary["requests_total"], len(report["audit_log"]))
            self.assertEqual(report["scope"]["authorized_by"], "Unit Test Operator")
            self.assertEqual(report["scope"]["engagement"], "Unit test against in-process lab")
            self.assertEqual(report["planner_decisions"], decisions)
            self.assertEqual(report["refused_attempts"], [])
            self.assertEqual(list(report["stages"].keys()), ["recon", "fingerprint", "checks", "prove", "report"])
            self.assertEqual(report["manifest"]["path"], "manifest.json")

            findings = report["findings"]
            self.assertEqual(len(findings), 12)
            scores = [finding["cvss"]["base_score"] for finding in findings]
            self.assertEqual(scores, sorted(scores, reverse=True))
            self.assertEqual(findings[0]["id"], "F-012")
            self.assertEqual(findings[0]["severity"], "Critical")
            self.assertEqual(findings[1]["id"], "F-006")
            self.assertEqual(findings[1]["severity"], "High")
            self.assertEqual({finding["id"] for finding in findings}, {f"F-{i:03d}" for i in range(1, 13)})
            for finding in findings:
                recomputed = score_vector(finding["cvss"]["vector"])
                self.assertEqual(recomputed.base_score, finding["cvss"]["base_score"])
                self.assertEqual(recomputed.severity, finding["cvss"]["severity"])
                self.assertEqual(finding["severity"], recomputed.severity)
                self.assertTrue(finding["description"])
                self.assertTrue(finding["rationale"])
                self.assertTrue(finding["remediation"])
                self.assertTrue(finding["evidence"]["reproduced"])
                evidence_path = run_dir / finding["evidence"]["path"]
                self.assertTrue(evidence_path.is_file())
                self.assertEqual(sha256_file(evidence_path), finding["evidence"]["sha256"])
                self.assertRegex(finding["evidence"]["sha256"], r"^[0-9a-f]{64}$")
                self.assertTrue(finding["proof"]["type"] in ("http", "tcp", "tls"))
            bucket_counts = {key: 0 for key in ("critical", "high", "medium", "low", "none")}
            for finding in findings:
                bucket_counts[finding["severity"].lower()] += 1
            self.assertEqual(bucket_counts, result["by_severity"])

            # findings.json mirrors report.json's sorted, sanitized findings.
            findings_doc = json.loads((run_dir / "findings.json").read_text(encoding="utf-8"))
            self.assertEqual(findings_doc["count"], 12)
            self.assertEqual(findings_doc["findings"], findings)

            # Audit exports: every event is present in both formats.
            audit_doc = json.loads((run_dir / "audit.json").read_text(encoding="utf-8"))
            self.assertEqual(audit_doc["event_count"], len(report["audit_log"]))
            self.assertEqual(audit_doc["entries"], report["audit_log"])
            audit_lines = (run_dir / "audit.jsonl").read_text(encoding="utf-8").strip().splitlines()
            self.assertEqual(len(audit_lines), len(report["audit_log"]))
            self.assertEqual(json.loads(audit_lines[-1])["seq"], len(audit_lines))
            kinds = {entry["kind"] for entry in report["audit_log"]}
            self.assertTrue({"dns", "tcp", "http", "reverse_dns"}.issubset(kinds))
            self.assertTrue(all(entry["decision"] == "allowed" for entry in report["audit_log"]))

            run_doc = json.loads((run_dir / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(run_doc["run_id"], result["run_id"])
            self.assertEqual(run_doc["stages_done"], ["recon", "fingerprint", "checks", "prove", "report"])
            self.assertEqual(run_doc["planner"], "rule")
            self.assertEqual(run_doc["checks"]["executed"], [
                "missing-headers",
                "exposed-paths",
                "directory-listing",
                "banner-version-leak",
                "cors-wildcard-credentials",
                "tls-posture",
                "default-credentials",
                "exposed-dangerous-ports",
            ])

            # Evidence contents: request line, response headers, body hash, timestamp.
            git_evidence = json.loads((run_dir / "evidence" / "F-006.json").read_text(encoding="utf-8"))
            self.assertEqual(git_evidence["schema"], "sentinel-rt/evidence/v1")
            self.assertEqual(git_evidence["finding_id"], "F-006")
            self.assertEqual(git_evidence["proof_type"], "http")
            self.assertEqual(git_evidence["request_line"], "GET /.git/config HTTP/1.1")
            self.assertEqual(git_evidence["request_headers"]["Host"], f"127.0.0.1:{self.lab.port}")
            self.assertEqual(git_evidence["response_status"], 200)
            header_names = [header["name"].lower() for header in git_evidence["response_headers"]]
            self.assertIn("server", header_names)
            self.assertIn("content-length", header_names)
            self.assertRegex(git_evidence["body_sha256"], r"^[0-9a-f]{64}$")
            self.assertIn("[core]", git_evidence["body_preview"])
            self.assertTrue(git_evidence["timestamp"].endswith("Z"))
            self.assertTrue(git_evidence["reproduced"])
            self.assertEqual(git_evidence["verification"]["kind"], "path_accessible")
            self.assertTrue(git_evidence["verification"]["passed"])

            # Missing-header evidence really shows the header absent from the fresh response.
            header_evidence = json.loads((run_dir / "evidence" / "F-001.json").read_text(encoding="utf-8"))
            self.assertEqual(header_evidence["request_line"], "GET / HTTP/1.1")
            header_names = {header["name"].lower() for header in header_evidence["response_headers"]}
            self.assertNotIn("content-security-policy", header_names)
            self.assertTrue(header_evidence["verification"]["passed"])

            # Default credential evidence redacts the password; no plaintext password anywhere.
            cred_evidence = json.loads((run_dir / "evidence" / "F-012.json").read_text(encoding="utf-8"))
            self.assertEqual(cred_evidence["request_line"], "POST /api/login HTTP/1.1")
            self.assertEqual(cred_evidence["request_body"], {"username": "admin", "password": "<redacted>"})
            self.assertRegex(cred_evidence["request_body_sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(cred_evidence["response_status"], 200)
            self.assertTrue(cred_evidence["reproduced"])
            for path in run_dir.rglob("*"):
                if path.is_file():
                    text = path.read_text(encoding="utf-8", errors="replace")
                    self.assertNotIn('"password":"admin"', text, str(path))
                    self.assertNotIn('"password": "admin"', text, str(path))
                    self.assertNotIn("password=admin", text, str(path))

            # report.md
            markdown = (run_dir / "report.md").read_text(encoding="utf-8")
            for expected in [
                "# sentinel-rt Security Assessment Report",
                "## Executive summary",
                "| Critical | 1 |",
                "| High | 1 |",
                "| **Total** | **12** |",
                "Risk rating:** Critical",
                "## Scope & authorization",
                "Unit Test Operator",
                "unit-test-scope.json",
                "## Findings",
                "### Critical (1)",
                "### High (1)",
                "#### F-012",
                "Default credentials accepted for user 'admin'",
                "#### F-006",
                "**Remediation:**",
                "## Planner decisions",
                "## Stage summary",
                "## Scope enforcement & refused actions",
                "No out-of-scope requests were attempted during this run.",
                "## Audit log",
                "<details>",
                "## Evidence manifest",
                "manifest.json",
            ]:
                self.assertIn(expected, markdown, expected)
            for finding in findings:
                self.assertIn(finding["id"], markdown)
                self.assertIn(finding["evidence"]["sha256"], markdown)

    def test_verify_detects_tampering_missing_and_extra_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.run_http(tmp)
            run_dir = Path(result["run_dir"])
            self.assertTrue(verify_run(run_dir)["ok"])

            tampered = Path(tmp) / "tampered"
            shutil.copytree(run_dir, tampered)
            with open(tampered / "evidence" / "F-006.json", "a", encoding="utf-8") as handle:
                handle.write(" ")
            result_tampered = verify_run(tampered)
            self.assertFalse(result_tampered["ok"])
            self.assertTrue(any("hash mismatch: evidence/F-006.json" in issue for issue in result_tampered["issues"]))
            self.assertTrue(any("size mismatch: evidence/F-006.json" in issue for issue in result_tampered["issues"]))

            missing = Path(tmp) / "missing"
            shutil.copytree(run_dir, missing)
            (missing / "report.md").unlink()
            result_missing = verify_run(missing)
            self.assertFalse(result_missing["ok"])
            self.assertIn("missing artifact: report.md", result_missing["issues"])

            extra = Path(tmp) / "extra"
            shutil.copytree(run_dir, extra)
            (extra / "evidence" / "injected.json").write_text("{}", encoding="utf-8")
            result_extra = verify_run(extra)
            self.assertFalse(result_extra["ok"])
            self.assertIn("unexpected file not covered by manifest: evidence/injected.json", result_extra["issues"])

            no_manifest = Path(tmp) / "no-manifest"
            shutil.copytree(run_dir, no_manifest)
            (no_manifest / "manifest.json").unlink()
            result_no_manifest = verify_run(no_manifest)
            self.assertFalse(result_no_manifest["ok"])
            self.assertTrue(any("manifest not found" in issue for issue in result_no_manifest["issues"]))

            malformed = Path(tmp) / "malformed"
            shutil.copytree(run_dir, malformed)
            (malformed / "manifest.json").write_text("{broken", encoding="utf-8")
            result_malformed = verify_run(malformed)
            self.assertFalse(result_malformed["ok"])
            self.assertTrue(any("manifest is unreadable" in issue for issue in result_malformed["issues"]))

    def test_tls_lab_run_and_tls_protocol_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope(scope_dict_for(https_port=self.lab.https_port))
            runner = Runner(scope, out_dir=tmp, scope_display="tls-scope.json")
            result = runner.run()
            self.assertEqual(result["findings_count"], 13)
            self.assertEqual(result["reproduced"], 13)
            self.assertEqual(result["evidence_failures"], 0)
            self.assertEqual(result["requests_denied"], 0)
            run_dir = Path(result["run_dir"])
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            titles = [finding["title"] for finding in report["findings"]]
            self.assertIn("Missing Strict-Transport-Security header", titles)
            tls_findings = [finding for finding in report["findings"] if finding["plugin"] == "tls-posture"]
            self.assertEqual(len(tls_findings), 1)
            tls_finding = tls_findings[0]
            self.assertEqual(tls_finding["id"], "F-013")
            self.assertIn("TLS certificate", tls_finding["title"])
            self.assertEqual(tls_finding["proof"]["type"], "tls")
            evidence = json.loads((run_dir / "evidence" / "F-013.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["proof_type"], "tls")
            self.assertTrue(evidence["request_line"].startswith("TLS-HANDSHAKE 127.0.0.1:"))
            self.assertEqual(evidence["response_status"], "handshake-ok")
            header_names = {header["name"] for header in evidence["response_headers"]}
            self.assertIn("tls.cert.not_after", header_names)
            self.assertIn("tls.version", header_names)
            self.assertIn("tls.protocols", header_names)
            self.assertRegex(evidence["body_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(evidence["timestamp"].endswith("Z"))
            self.assertTrue(evidence["reproduced"])
            self.assertEqual(evidence["verification"]["kind"], "tls_cert_expiry")
            self.assertLess(evidence["tls"]["cert"]["days_remaining"], 30)
            self.assertTrue(any(entry["kind"] == "tls" and entry["status"] == "ok" for entry in report["audit_log"]))
            self.assertTrue(verify_run(run_dir)["ok"])
            markdown = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("### Low (5)", markdown)

    def test_adaptive_branch_when_no_ports_are_open(self):
        holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        holder.bind(("127.0.0.1", 0))
        closed_port = holder.getsockname()[1]
        holder.close()
        with tempfile.TemporaryDirectory() as tmp:
            scope = Scope(
                {
                    "targets": [f"127.0.0.1:{closed_port}"],
                    "exclude": [],
                    "ports": [closed_port],
                    "rate_limit": 100,
                    "timeout": 0.4,
                    "authorized_by": "Branch Test",
                    "engagement": "closed port branch",
                }
            )
            result = Runner(scope, out_dir=tmp).run()
            self.assertEqual(result["findings_count"], 0)
            self.assertEqual(result["reproduced"], 0)
            decisions = result["planner_decisions"]
            self.assertEqual([item["stage"] for item in decisions], ["recon", "report"])
            self.assertIn("No open ports", decisions[1]["reason"])
            self.assertEqual(result["artifacts_hashed"], 6)
            run_dir = Path(result["run_dir"])
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(list(report["stages"].keys()), ["recon", "report"])
            self.assertEqual(report["findings"], [])
            self.assertNotIn("fingerprint", report["stages"])
            self.assertEqual(report["scope"]["authorized_by"], "Branch Test")
            markdown = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("No findings were produced in this run.", markdown)
            self.assertTrue(verify_run(run_dir)["ok"])
            self.assertEqual(len(list((run_dir / "evidence").glob("*"))), 0)

    def test_excluded_target_refused_and_logged_in_full_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = scope_dict_for(http_port=self.lab.port, exclude=[f"127.0.0.1:{self.lab.port}"])
            runner = Runner(Scope(data), out_dir=tmp, scope_display="excluded-scope.json")
            result = runner.run()
            self.assertEqual(result["findings_count"], 0)
            self.assertEqual(result["requests_denied"], 1)
            self.assertEqual([item["stage"] for item in result["planner_decisions"]], ["recon", "report"])
            run_dir = Path(result["run_dir"])
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["refused_attempts"]), 1)
            refused = report["refused_attempts"][0]
            self.assertEqual(refused["kind"], "dns")
            self.assertIn("excluded by rule", refused["reason"])
            self.assertIn("exclusions always win", refused["reason"])
            self.assertEqual(report["audit_log"][0]["decision"], "denied")
            self.assertEqual(report["scope"]["exclude"], [f"127.0.0.1:{self.lab.port}"])
            self.assertEqual(report["stages"]["recon"]["summary"]["refused"], 1)
            markdown = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("## Scope enforcement & refused actions", markdown)
            self.assertIn("exclusions always win", markdown)
            self.assertTrue(verify_run(run_dir)["ok"])

    def test_invalid_llm_json_falls_back_to_rule_in_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = ConstantInvalidClient("not JSON at all")
            planner = LLMPlanner(client, rule=RulePlanner())
            result = self.run_http(tmp, planner=planner, planner_name="llm")
            self.assertEqual(result["findings_count"], 12)
            self.assertEqual(result["reproduced"], 12)
            decisions = result["planner_decisions"]
            self.assertEqual(
                [item["stage"] for item in decisions],
                ["recon", "fingerprint", "checks", "prove", "report"],
            )
            self.assertTrue(all(item["source"] == "fallback" for item in decisions))
            self.assertTrue(all(item["planner"] == "llm" for item in decisions))
            self.assertTrue(all("invalid LLM planner output after repair" in item["error"] for item in decisions))
            self.assertTrue(all("invalid JSON" in item["error"] for item in decisions))
            self.assertTrue(all(len(item["attempts"]) == 2 for item in decisions))
            self.assertEqual(client.calls, 10)
            run_dir = Path(result["run_dir"])
            report = json.loads((run_dir / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["run"]["planner"], "llm")
            self.assertTrue(all(item["source"] == "fallback" for item in report["planner_decisions"]))
            markdown = (run_dir / "report.md").read_text(encoding="utf-8")
            self.assertIn("`fallback`", markdown)
            self.assertIn("invalid LLM planner output after repair", markdown)
            self.assertTrue(verify_run(run_dir)["ok"])

    def test_valid_llm_planner_is_used_in_runner(self):
        with tempfile.TemporaryDirectory() as tmp:
            client = AllowedStageClient()
            planner = LLMPlanner(client, rule=RulePlanner())
            result = self.run_http(tmp, planner=planner, planner_name="llm")
            self.assertEqual(result["findings_count"], 12)
            decisions = result["planner_decisions"]
            self.assertEqual(
                [item["stage"] for item in decisions],
                ["recon", "fingerprint", "checks", "prove", "report"],
            )
            self.assertTrue(all(item["source"] == "llm" for item in decisions))
            self.assertTrue(all(item["error"] is None for item in decisions))
            self.assertTrue(all(item["reason"].startswith("LLM selected the allowed stage") for item in decisions))
            self.assertEqual(client.calls, 5)
            self.assertTrue(verify_run(Path(result["run_dir"]))["ok"])

    def test_scope_metadata_and_authorization_recorded(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = scope_dict_for(http_port=self.lab.port, exclude=["127.0.0.1:9999"])
            data["authorized_by"] = "Jane Doe, CISO (signed engagement #42)"
            data["engagement"] = "Q4 2026 internal web assessment"
            runner = Runner(Scope(data), out_dir=tmp, scope_display="engagement.json", creds=[])
            result = runner.run()
            self.assertEqual(result["authorized_by"], "Jane Doe, CISO (signed engagement #42)")
            report = json.loads((Path(result["run_dir"]) / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["scope"]["authorized_by"], "Jane Doe, CISO (signed engagement #42)")
            self.assertEqual(report["scope"]["engagement"], "Q4 2026 internal web assessment")
            self.assertEqual(report["scope"]["exclude"], ["127.0.0.1:9999"])
            markdown = (Path(result["run_dir"]) / "report.md").read_text(encoding="utf-8")
            self.assertIn("Jane Doe, CISO (signed engagement #42)", markdown)
            self.assertIn("Q4 2026 internal web assessment", markdown)
            # Without --creds, the default-credentials plugin is skipped and recorded as such.
            self.assertEqual(report["summary"]["findings_total"], 11)
            skipped = report["summary"]["plugins_skipped"]
            self.assertEqual(skipped[0]["plugin"], "default-credentials")
            self.assertIn("--creds", skipped[0]["reason"])


if __name__ == "__main__":
    unittest.main()

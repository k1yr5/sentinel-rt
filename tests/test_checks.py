import hashlib
import unittest
from types import SimpleNamespace

from sentinel.checks import PLUGINS, CheckContext, get_plugin
from sentinel.checks import headers as headers_plugin
from sentinel.checks import paths as paths_plugin
from sentinel.checks import ports as ports_plugin
from sentinel.checks import tls as tls_plugin
from sentinel.requester import Response
from tests.support import RunningLab, findings_for_plugin, prepare_lab_state, scope_dict_for


class LabCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = RunningLab(tls=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def http_state(self, creds=None):
        return prepare_lab_state(scope_dict_for(http_port=self.lab.port), creds=creds)

    def https_state(self, creds=None):
        return prepare_lab_state(scope_dict_for(https_port=self.lab.https_port), creds=creds)

    def test_missing_headers_http(self):
        state, _ctx = self.http_state()
        findings = findings_for_plugin(state, "missing-headers")
        titles = [finding["title"] for finding in findings]
        self.assertEqual(len(findings), 5)
        self.assertIn("Missing Content-Security-Policy header", titles)
        self.assertIn("Missing X-Frame-Options header", titles)
        self.assertIn("Missing X-Content-Type-Options header", titles)
        self.assertIn("Missing Referrer-Policy header", titles)
        self.assertIn("Missing Permissions-Policy header", titles)
        self.assertNotIn("Missing Strict-Transport-Security header", titles)
        for finding in findings:
            self.assertEqual(finding["proof"]["type"], "http")
            self.assertEqual(finding["proof"]["confirm"]["kind"], "header_absent")
            self.assertTrue(finding["remediation"])
            self.assertRegex(finding["cvss"]["vector"], r"^CVSS:3\.1/")

    def test_missing_headers_https_adds_hsts(self):
        state, _ctx = self.https_state()
        findings = findings_for_plugin(state, "missing-headers")
        titles = [finding["title"] for finding in findings]
        self.assertEqual(len(findings), 6)
        self.assertIn("Missing Strict-Transport-Security header", titles)

    def test_x_frame_options_suppressed_by_csp_frame_ancestors(self):
        endpoint = {
            "probe_url": "https://example.test/",
            "scheme": "https",
            "status": 200,
            "headers": [
                ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
                ("Permissions-Policy", "camera=()"),
                ("Strict-Transport-Security", "max-age=31536000"),
            ],
        }
        ctx = CheckContext(scope=None, requester=None, state={}, web_endpoints=[endpoint])
        findings = headers_plugin.run(ctx)
        titles = [finding["title"] for finding in findings]
        self.assertEqual(titles, [])
        endpoint["scheme"] = "http"
        ctx = CheckContext(scope=None, requester=None, state={}, web_endpoints=[endpoint])
        self.assertEqual(headers_plugin.run(ctx), [])

    def test_exposed_paths_against_lab(self):
        state, _ctx = self.http_state()
        findings = findings_for_plugin(state, "exposed-paths")
        targets = [finding["target"] for finding in findings]
        self.assertEqual(len(findings), 3)
        self.assertIn(f"http://127.0.0.1:{self.lab.port}/.git/config", targets)
        self.assertIn(f"http://127.0.0.1:{self.lab.port}/admin", targets)
        self.assertIn(f"http://127.0.0.1:{self.lab.port}/server-status", targets)
        self.assertEqual([finding["id"] for finding in findings], ["F-006", "F-007", "F-008"])
        by_path = {finding["details"]["path"]: finding for finding in findings}
        self.assertEqual(by_path["/.git/config"]["severity"], "High")
        self.assertEqual(by_path["/.git/config"]["cvss"]["base_score"], 7.5)
        for finding in findings:
            details = finding["details"]
            self.assertEqual(details["status"], 200)
            self.assertEqual(details["baseline_status"], 404)
            self.assertGreater(details["length_diff"], 16)
            self.assertEqual(finding["proof"]["confirm"]["kind"], "path_accessible")
            self.assertTrue(finding["proof"]["confirm"]["indicator"])

    def test_soft_404_baseline_logic(self):
        def resp(status, body):
            return Response(
                method="GET",
                url="http://x/",
                request_line="GET / HTTP/1.1",
                path="/",
                host="x",
                port=80,
                resolved_ip="127.0.0.1",
                status=status,
                body=body,
                body_sha256=hashlib.sha256(body).hexdigest(),
            )

        base = resp(404, b"not found custom page")
        self.assertTrue(paths_plugin._soft_404(resp(404, b"not found custom page"), base))
        self.assertTrue(paths_plugin._soft_404(resp(404, b"not found custom page!"), base))
        self.assertFalse(paths_plugin._soft_404(resp(200, b"not found custom page"), base))
        self.assertFalse(paths_plugin._soft_404(resp(404, b"x" * 100), base))
        soft_base = resp(200, b"<html>catch-all page</html>")
        self.assertTrue(paths_plugin._soft_404(resp(200, b"<html>catch-all page</html>"), soft_base))
        self.assertFalse(paths_plugin._soft_404(resp(200, b"<html>real admin panel with much more content</html>"), soft_base))

    def test_directory_listing_against_lab(self):
        state, _ctx = self.http_state()
        findings = findings_for_plugin(state, "directory-listing")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["target"], f"http://127.0.0.1:{self.lab.port}/uploads/")
        self.assertIn("/uploads/", finding["title"])
        self.assertEqual(finding["details"]["matched_marker"], "index of /uploads/")
        self.assertEqual(finding["proof"]["confirm"], {"kind": "body_contains", "indicator": "index of /uploads/"})
        self.assertEqual(finding["cvss"]["base_score"], 5.3)

    def test_banner_version_leak_against_lab(self):
        state, _ctx = self.http_state()
        findings = findings_for_plugin(state, "banner-version-leak")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIn("SentinelLab/0.9.4", finding["title"])
        self.assertEqual(finding["details"]["header"], "Server")
        self.assertEqual(finding["details"]["version_token"], "0.9.4")
        self.assertEqual(finding["proof"]["confirm"]["kind"], "header_contains")
        self.assertEqual(finding["proof"]["confirm"]["token"], "0.9.4")

    def test_cors_wildcard_credentials_against_lab(self):
        state, _ctx = self.http_state()
        findings = findings_for_plugin(state, "cors-wildcard-credentials")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["details"]["access_control_allow_origin"], "*")
        self.assertEqual(finding["details"]["access_control_allow_credentials"], "true")
        self.assertEqual(finding["details"]["origin_sent"], "https://sentinel-rt.invalid")
        self.assertEqual(finding["proof"]["headers"], {"Origin": "https://sentinel-rt.invalid"})
        self.assertEqual(finding["cvss"]["base_score"], 6.1)

    def test_default_credentials_only_when_creds_supplied(self):
        state, _ctx = self.http_state()
        skipped = {item["plugin"]: item["reason"] for item in state["checks"]["skipped"]}
        self.assertIn("default-credentials", skipped)
        self.assertIn("--creds", skipped["default-credentials"])
        self.assertEqual(findings_for_plugin(state, "default-credentials"), [])

        state, ctx = self.http_state(creds=[("admin", "wrong"), ("admin", "admin")])
        skipped_ids = [item["plugin"] for item in state["checks"]["skipped"]]
        self.assertNotIn("default-credentials", skipped_ids)
        findings = findings_for_plugin(state, "default-credentials")
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIn("'admin'", finding["title"])
        self.assertEqual(finding["severity"], "Critical")
        self.assertEqual(finding["cvss"]["base_score"], 9.8)
        self.assertEqual(finding["details"]["attempted_status"], 200)
        self.assertEqual(finding["details"]["baseline_status"], 401)
        self.assertEqual(finding["proof"]["body_obj"]["password"], "<redacted>")
        self.assertEqual(finding["proof"]["secret_body_obj"]["password"], "admin")
        posts = [entry for entry in ctx.audit.entries if entry.get("kind") == "http" and entry.get("method") == "POST"]
        self.assertEqual(len(posts), 3)
        self.assertTrue(all(entry["decision"] == "allowed" for entry in posts))
        self.assertTrue(any(entry["purpose"].endswith(":baseline") for entry in posts))

    def test_dangerous_port_plugin_mapping_and_lab(self):
        state, _ctx = self.http_state()
        self.assertEqual(findings_for_plugin(state, "exposed-dangerous-ports"), [])

        for port in (21, 23, 445, 3389, 6379, 27017, 9200):
            self.assertIn(port, ports_plugin.DANGEROUS_PORTS)
        self.assertNotIn(self.lab.port, ports_plugin.DANGEROUS_PORTS)
        self.assertNotIn(self.lab.https_port, ports_plugin.DANGEROUS_PORTS)

        host_records = [
            {
                "host": "127.0.0.1",
                "ips": ["127.0.0.1"],
                "open_ports": [
                    {"port": 6379, "banner": "+PONG\r\n", "banner_sha256": hashlib.sha256(b"+PONG\r\n").hexdigest(), "resolved_ip": "127.0.0.1"},
                    {"port": self.lab.port, "banner": "", "resolved_ip": "127.0.0.1"},
                ],
            },
            {"host": "127.0.0.1", "ips": ["127.0.0.1"], "open_ports": [{"port": 6379, "banner": ""}]},
        ]
        ctx = CheckContext(scope=None, requester=None, state={}, host_records=host_records)
        findings = ports_plugin.run(ctx)
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertIn("Redis", finding["title"])
        self.assertEqual(finding["details"]["service"], "Redis")
        self.assertIn("authentication", finding["rationale"].lower())
        self.assertEqual(finding["cvss"]["base_score"], 9.8)
        self.assertEqual(finding["severity"], "Critical")
        self.assertEqual(finding["proof"], {"type": "tcp", "host": "127.0.0.1", "port": 6379, "confirm": {"kind": "tcp_open"}})

    def test_tls_posture_cert_expiry_against_lab(self):
        state, _ctx = self.https_state()
        findings = findings_for_plugin(state, "tls-posture")
        self.assertTrue(any("TLS certificate" in finding["title"] for finding in findings))
        expiry = [finding for finding in findings if "certificate" in finding["title"].lower()]
        self.assertEqual(len(expiry), 1)
        finding = expiry[0]
        self.assertLess(finding["details"]["days_remaining"], 30)
        self.assertEqual(finding["proof"]["type"], "tls")
        self.assertEqual(finding["proof"]["confirm"]["kind"], "tls_cert_expiry")
        self.assertIn("localhost", finding["details"]["subject"])

    def test_tls_posture_weak_protocol_and_expired_cert_synthetic(self):
        endpoint = {
            "scheme": "https",
            "host": "127.0.0.1",
            "port": 8443,
            "probe_url": "https://127.0.0.1:8443/",
            "tls": {
                "connected": True,
                "version": "TLSv1.2",
                "protocols": {"TLSv1.0": True, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
                "protocols_supported": ["TLSv1.0", "TLSv1.2", "TLSv1.3"],
                "cert": {
                    "subject": "commonName=future.test",
                    "issuer": "commonName=Test CA",
                    "not_before": "2026-01-01T00:00:00Z",
                    "not_after": "2027-12-31T00:00:00Z",
                    "days_remaining": 365.0,
                    "expired": False,
                    "self_signed": False,
                    "sha256": "0" * 64,
                },
            },
        }
        ctx = CheckContext(scope=None, requester=None, state={}, web_endpoints=[endpoint])
        findings = tls_plugin.run(ctx)
        self.assertEqual(len(findings), 1)
        self.assertIn("TLSv1.0", findings[0]["title"])
        self.assertEqual(findings[0]["proof"]["confirm"], {"kind": "tls_weak_protocols", "protocols": ["TLSv1.0"]})
        self.assertEqual(findings[0]["severity"], "Medium")
        self.assertEqual(findings[0]["cvss"]["base_score"], 5.9)

        expired_endpoint = {
            "scheme": "https",
            "host": "example.test",
            "port": 443,
            "probe_url": "https://example.test/",
            "tls": {
                "connected": True,
                "version": "TLSv1.3",
                "protocols": {"TLSv1.0": False, "TLSv1.1": False, "TLSv1.2": True, "TLSv1.3": True},
                "protocols_supported": ["TLSv1.2", "TLSv1.3"],
                "cert": {
                    "subject": "commonName=expired.test",
                    "issuer": "commonName=Old CA",
                    "not_before": "2020-01-01T00:00:00Z",
                    "not_after": "2021-01-01T00:00:00Z",
                    "days_remaining": -100.0,
                    "expired": True,
                    "self_signed": False,
                    "sha256": "1" * 64,
                },
            },
        }
        findings = tls_plugin.run(CheckContext(scope=None, requester=None, state={}, web_endpoints=[expired_endpoint]))
        self.assertEqual(len(findings), 1)
        self.assertIn("expired", findings[0]["title"])
        self.assertEqual(findings[0]["proof"]["confirm"]["kind"], "tls_cert_expiry")

    def test_all_plugins_execute_on_full_lab(self):
        state, _ctx = self.http_state(creds=[("admin", "admin")])
        self.assertEqual(state["checks"]["executed"], [plugin.id for plugin in PLUGINS])
        self.assertEqual(state["checks"]["skipped"], [])
        self.assertIsNotNone(get_plugin("missing-headers"))
        self.assertIsNone(get_plugin("does-not-exist"))
        self.assertEqual(len(state["findings"]), 12)
        ids = [finding["id"] for finding in state["findings"]]
        self.assertEqual(ids, [f"F-{index:03d}" for index in range(1, 13)])
        for finding in state["findings"]:
            self.assertTrue(finding["proof"]["type"] in ("http", "tcp", "tls"))
            self.assertTrue((finding["proof"].get("confirm") or {}).get("kind"))
            self.assertTrue(finding["description"])
            self.assertTrue(finding["rationale"])
            self.assertTrue(finding["remediation"])
            self.assertTrue(finding["target"])


if __name__ == "__main__":
    unittest.main()

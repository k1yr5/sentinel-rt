import json
import socket
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sentinel.audit import AuditLog
from sentinel.requester import (
    MethodNotAllowedError,
    RequestError,
    Requester,
    TokenBucket,
)
from sentinel.scope import OutOfScopeError, Scope
from sentinel.util import sha256_bytes
from tests.support import RunningLab, scope_dict_for


class FakeClock:
    def __init__(self):
        self.now = 100.0
        self.sleeps = []

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


class TokenBucketTests(unittest.TestCase):
    def test_burst_then_refill(self):
        clock = FakeClock()
        bucket = TokenBucket(rate=2, capacity=2, clock=clock.monotonic, sleep=clock.sleep)
        self.assertEqual(bucket.acquire(), 0.0)
        self.assertEqual(bucket.acquire(), 0.0)
        self.assertEqual(clock.sleeps, [])
        waited = bucket.acquire()
        self.assertAlmostEqual(waited, 0.5)
        self.assertEqual(clock.sleeps, [0.5])
        self.assertAlmostEqual(bucket.total_waited, 0.5)
        # Simulate time passing outside acquire; tokens refill up to capacity.
        clock.now += 10
        self.assertEqual(bucket.acquire(2), 0.0)

    def test_default_capacity_and_validation(self):
        clock = FakeClock()
        slow = TokenBucket(rate=0.5, clock=clock.monotonic, sleep=clock.sleep)
        self.assertEqual(slow.capacity, 1.0)
        self.assertEqual(slow.acquire(), 0.0)
        self.assertAlmostEqual(slow.acquire(), 2.0)
        with self.assertRaises(ValueError):
            TokenBucket(rate=0)
        with self.assertRaises(ValueError):
            TokenBucket(rate=1, capacity=0)
        with self.assertRaises(ValueError):
            slow.acquire(5)

    def test_thread_safety(self):
        # Real clock: reservations give each concurrent caller a deterministic wait slot.
        bucket = TokenBucket(rate=100, capacity=1)
        results = []
        lock = threading.Lock()

        def worker():
            waited = bucket.acquire()
            with lock:
                results.append(waited)

        threads = [threading.Thread(target=worker, daemon=True) for _ in range(6)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        self.assertTrue(all(not thread.is_alive() for thread in threads))
        self.assertEqual(len(results), 6)
        self.assertEqual(sum(1 for waited in results if waited == 0.0), 1)
        self.assertGreater(bucket.total_waited, 0.0)


class _RedirectHandler(BaseHTTPRequestHandler):
    target = ""

    def do_GET(self):  # noqa: N802
        self.send_response(302)
        self.send_header("Location", self.target)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


class RequesterHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lab = RunningLab().start()

    @classmethod
    def tearDownClass(cls):
        cls.lab.stop()

    def requester(self, **scope_overrides):
        data = scope_dict_for(http_port=self.lab.port)
        data.update(scope_overrides)
        scope = Scope(data)
        audit = AuditLog()
        req = Requester(scope, audit, banner_timeout=0.05)
        return req, audit

    def test_http_get_contract_and_audit(self):
        req, audit = self.requester()
        url = f"http://127.0.0.1:{self.lab.port}/.git/config"
        response = req.request("GET", url, purpose="unit:get")
        self.assertIsNone(response.error)
        self.assertEqual(response.status, 200)
        self.assertEqual(response.request_line, "GET /.git/config HTTP/1.1")
        self.assertEqual(response.host, "127.0.0.1")
        self.assertEqual(response.port, self.lab.port)
        self.assertEqual(response.resolved_ip, "127.0.0.1")
        self.assertEqual(response.request_headers["Host"], f"127.0.0.1:{self.lab.port}")
        self.assertIn("sentinel-rt/", response.request_headers["User-Agent"])
        self.assertEqual(response.header("server"), "SentinelLab/0.9.4")
        self.assertIn(b"[core]", response.body)
        self.assertEqual(response.body_sha256, sha256_bytes(response.body))
        self.assertEqual(response.body_bytes, len(response.body))
        self.assertFalse(response.truncated)
        self.assertTrue(response.timestamp.endswith("Z"))
        self.assertEqual(len(audit.entries), 1)
        entry = audit.entries[0]
        self.assertEqual(entry["kind"], "http")
        self.assertEqual(entry["decision"], "allowed")
        self.assertEqual(entry["method"], "GET")
        self.assertEqual(entry["status"], 200)
        self.assertEqual(entry["bytes"], len(response.body))
        self.assertEqual(entry["purpose"], "unit:get")
        self.assertEqual(entry["resolved_ip"], "127.0.0.1")
        self.assertIsNone(entry["error"])

    def test_head_and_post_allowed(self):
        req, audit = self.requester()
        base = f"http://127.0.0.1:{self.lab.port}"
        head = req.request("HEAD", base + "/admin", purpose="unit:head")
        self.assertEqual(head.status, 200)
        self.assertEqual(head.body, b"")
        self.assertEqual(head.body_sha256, sha256_bytes(b""))
        self.assertIsNotNone(head.header("Content-Length"))

        body = json.dumps({"username": "admin", "password": "admin"}).encode()
        post = req.request(
            "POST",
            base + "/api/login",
            headers={"Content-Type": "application/json"},
            body=body,
            purpose="unit:post",
        )
        self.assertEqual(post.status, 200)
        self.assertIn(b'"authenticated":true', post.body)
        self.assertEqual(post.request_line, "POST /api/login HTTP/1.1")
        self.assertEqual(post.request_headers["Content-Length"], str(len(body)))
        self.assertEqual([entry["method"] for entry in audit.entries], ["HEAD", "POST"])

    def test_max_bytes_truncates_and_hashes_only_captured_bytes(self):
        req, audit = self.requester(max_bytes=256)
        response = req.request("GET", f"http://127.0.0.1:{self.lab.port}/")
        self.assertEqual(response.status, 200)
        self.assertTrue(response.truncated)
        self.assertEqual(len(response.body), 256)
        self.assertEqual(response.body_bytes, 256)
        self.assertEqual(response.body_sha256, sha256_bytes(response.body))
        self.assertTrue(audit.entries[-1]["truncated"])

    def test_method_allowlist_and_header_guards(self):
        req, audit = self.requester()
        base = f"http://127.0.0.1:{self.lab.port}"
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
            with self.assertRaises(MethodNotAllowedError):
                req.request(method, base + "/")
            self.assertEqual(audit.entries[-1]["decision"], "denied")
            self.assertIn("allowlist", audit.entries[-1]["error"])
        with self.assertRaises(RequestError):
            req.request("GET", base + "/", headers={"Host": "evil.example"})
        self.assertEqual(audit.entries[-1]["decision"], "denied")
        with self.assertRaises(RequestError):
            req.request("GET", base + "/", headers={"X-Test": "ok\r\nInjected: yes"})
        self.assertEqual(audit.entries[-1]["decision"], "denied")

    def test_network_error_returns_response_and_logs(self):
        port_holder = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        port_holder.bind(("127.0.0.1", 0))
        closed_port = port_holder.getsockname()[1]
        port_holder.close()
        scope = Scope(scope_dict_for(http_port=closed_port, timeout=0.5))
        audit = AuditLog()
        req = Requester(scope, audit, timeout=0.5)
        response = req.request("GET", f"http://127.0.0.1:{closed_port}/")
        self.assertIsNotNone(response.error)
        self.assertIsNone(response.status)
        entry = audit.entries[-1]
        self.assertEqual(entry["decision"], "allowed")
        self.assertEqual(entry["status"], None)
        self.assertTrue(entry["error"])

    def test_rate_limiter_is_applied_by_requester(self):
        clock = FakeClock()
        data = scope_dict_for(http_port=self.lab.port, rate_limit=2)
        scope = Scope(data)
        audit = AuditLog()
        req = Requester(scope, audit, banner_timeout=0.05, clock=clock.monotonic, sleep=clock.sleep)
        for _ in range(4):
            response = req.request("GET", f"http://127.0.0.1:{self.lab.port}/server-status")
            self.assertEqual(response.status, 200)
        self.assertEqual(clock.sleeps, [0.5, 0.5])
        self.assertAlmostEqual(req.limiter.total_waited, 1.0)
        self.assertEqual(len(audit.entries), 4)

    def test_redirect_to_out_of_scope_is_refused_and_logged(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        port_a = server.server_address[1]
        # Pick a different port that is not in scope. No listener is needed.
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port_b = probe.getsockname()[1]
        probe.close()
        _RedirectHandler.target = f"http://127.0.0.1:{port_b}/outside"
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        try:
            scope = Scope(
                {
                    "targets": [f"http://127.0.0.1:{port_a}"],
                    "exclude": [],
                    "ports": [port_a],
                    "rate_limit": 100,
                    "authorized_by": "Redirect Test",
                }
            )
            audit = AuditLog()
            req = Requester(scope, audit)
            with self.assertRaises(OutOfScopeError) as ctx:
                req.request(
                    "GET", f"http://127.0.0.1:{port_a}/start", purpose="unit:redirect", follow_redirects=True
                )
            self.assertEqual(ctx.exception.port, port_b)
            self.assertEqual(len(audit.entries), 2)
            self.assertEqual(audit.entries[0]["status"], 302)
            self.assertEqual(audit.entries[0]["decision"], "allowed")
            denied = audit.entries[1]
            self.assertEqual(denied["decision"], "denied")
            self.assertEqual(denied["status"], "refused")
            self.assertEqual(denied["port"], port_b)
            self.assertEqual(denied["redirected_from"], f"http://127.0.0.1:{port_a}/start")
            self.assertIn("not covered by any allow rule", denied["error"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


class RequesterNetworkTests(unittest.TestCase):
    def test_tcp_probe_captures_banner(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]

        def serve_banner():
            conn, _addr = listener.accept()
            try:
                conn.sendall(b"SSH-2.0-SentinelLabTest\r\n")
                time.sleep(0.1)
            finally:
                conn.close()
                listener.close()

        thread = threading.Thread(target=serve_banner, daemon=True)
        thread.start()
        try:
            scope = Scope(
                {
                    "targets": [f"127.0.0.1:{port}"],
                    "ports": [port],
                    "rate_limit": 100,
                    "authorized_by": "Banner Test",
                }
            )
            audit = AuditLog()
            req = Requester(scope, audit, timeout=2)
            result = req.tcp_probe("127.0.0.1", port, purpose="unit:banner")
            thread.join(timeout=2)
        finally:
            try:
                listener.close()
            except OSError:
                pass
        self.assertTrue(result["connected"])
        self.assertIn("SSH-2.0-SentinelLabTest", result["banner"])
        self.assertEqual(result["banner_bytes"], len(b"SSH-2.0-SentinelLabTest\r\n"))
        self.assertEqual(result["banner_sha256"], sha256_bytes(b"SSH-2.0-SentinelLabTest\r\n"))
        entry = audit.entries[-1]
        self.assertEqual(entry["kind"], "tcp")
        self.assertEqual(entry["status"], "open")
        self.assertEqual(entry["bytes"], result["banner_bytes"])

    def test_tls_info_reports_certificate_and_protocols(self):
        with RunningLab(tls=True) as lab:
            scope = Scope(scope_dict_for(https_port=lab.https_port))
            audit = AuditLog()
            req = Requester(scope, audit, timeout=3)
            info = req.tls_info("127.0.0.1", lab.https_port, purpose="unit:tls")
            self.assertTrue(info["connected"], info.get("error"))
            self.assertIn(info["version"], ("TLSv1.2", "TLSv1.3"))
            self.assertIsNotNone(info["cipher"])
            self.assertIn("localhost", info["cert"]["subject"])
            self.assertIn("localhost", info["cert"]["issuer"])
            self.assertTrue(info["cert"]["self_signed"])
            self.assertIsNotNone(info["cert"]["not_after"])
            self.assertIsNotNone(info["cert"]["days_remaining"])
            self.assertRegex(info["cert"]["sha256"], r"^[0-9a-f]{64}$")
            self.assertEqual(set(info["protocols"].keys()), {"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"})
            self.assertTrue(info["protocols"]["TLSv1.2"] or info["protocols"]["TLSv1.3"])
            self.assertTrue(info["protocols"]["TLSv1.2"])
            self.assertTrue(info["protocols"]["TLSv1.3"])
            entry = audit.entries[-1]
            self.assertEqual(entry["kind"], "tls")
            self.assertEqual(entry["decision"], "allowed")
            self.assertEqual(entry["status"], "ok")

    def test_reverse_lookup_is_audited(self):
        scope = Scope(
            {
                "targets": ["127.0.0.1"],
                "ports": [8088],
                "rate_limit": 100,
                "authorized_by": "Reverse DNS Test",
            }
        )
        audit = AuditLog()
        req = Requester(scope, audit)
        name = req.reverse_lookup("127.0.0.1", "127.0.0.1", 8088, purpose="unit:rdns")
        self.assertTrue(name is None or isinstance(name, str))
        entry = audit.entries[-1]
        self.assertEqual(entry["kind"], "reverse_dns")
        self.assertEqual(entry["decision"], "allowed")
        self.assertEqual(entry["ip"], "127.0.0.1")


if __name__ == "__main__":
    unittest.main()

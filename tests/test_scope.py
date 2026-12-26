import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sentinel.audit import AuditLog
from sentinel.requester import MethodNotAllowedError, Requester
from sentinel.scope import (
    OutOfScopeError,
    Scope,
    ScopeError,
    parse_scope_text,
    parse_yaml_lite,
    quick_scope,
)


def make_scope(**overrides):
    data = {
        "targets": ["127.0.0.1"],
        "exclude": [],
        "ports": [8088],
        "rate_limit": 100,
        "max_threads": 2,
        "authorized_by": "Unit Test Authorizer",
        "engagement": "scope tests",
    }
    data.update(overrides)
    return Scope(data)


class ScopeEnforcementTests(unittest.TestCase):
    def test_allowed_target_resolves_inside_scope(self):
        scope = make_scope()
        auth = scope.check_host("127.0.0.1", 8088)
        self.assertEqual(auth.ip, "127.0.0.1")
        self.assertEqual(auth.host, "127.0.0.1")
        self.assertIn("127.0.0.1", auth.allowed_by)

    def test_out_of_scope_ip_is_refused_with_reason(self):
        scope = make_scope()
        with self.assertRaises(OutOfScopeError) as ctx:
            scope.check_host("192.0.2.10", 8088)
        self.assertIn("192.0.2.10", str(ctx.exception))
        self.assertIn("not covered by any allow rule", ctx.exception.reason)

    def test_loopback_is_not_implicitly_allowed(self):
        scope = make_scope(targets=["192.0.2.10"])
        with self.assertRaises(OutOfScopeError) as ctx:
            scope.check_host("127.0.0.1", 8088)
        self.assertIn("not covered by any allow rule", ctx.exception.reason)

    def test_port_must_be_inside_url_scope(self):
        scope = make_scope(targets=["http://127.0.0.1:8088"])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])
        allowed, reason = scope.is_allowed("127.0.0.1", 8089)
        self.assertFalse(allowed)
        self.assertIn("not covered by any allow rule", reason)

    def test_host_without_port_allows_configured_ports(self):
        scope = make_scope(targets=["127.0.0.1"], ports=[8088, 8089])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8089)[0])
        self.assertTrue(scope.is_allowed("127.0.0.1", 9000)[0])

    def test_cidr_allow_and_excludes_always_win(self):
        scope = make_scope(targets=["127.0.0.0/30"], exclude=["127.0.0.2"])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])
        allowed, reason = scope.is_allowed("127.0.0.2", 8088)
        self.assertFalse(allowed)
        self.assertIn("excluded by rule '127.0.0.2'", reason)
        self.assertIn("exclusions always win", reason)
        # 127.0.0.4 is outside the /30 network entirely and is denied.
        self.assertFalse(scope.is_allowed("127.0.0.4", 8088)[0])

    def test_exclude_host_port_wins_over_broad_allow(self):
        scope = make_scope(targets=["127.0.0.0/8"], exclude=["127.0.0.1:8088"])
        self.assertFalse(scope.is_allowed("127.0.0.1", 8088)[0])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8089)[0])

    def test_exclude_ip_wins_over_allowed_url_and_hostname(self):
        scope = make_scope(targets=["http://127.0.0.1:8088"], exclude=["127.0.0.1"])
        allowed, reason = scope.is_allowed("127.0.0.1", 8088)
        self.assertFalse(allowed)
        self.assertIn("excluded", reason)

        scope2 = make_scope(targets=["localhost"], ports=[8088], exclude=["127.0.0.1"])
        # localhost resolves to both ::1 and 127.0.0.1 on most systems; the IPv4
        # exclusion must block the host as soon as any resolved IP matches it.
        if socket.getaddrinfo("localhost", 8088, type=socket.SOCK_STREAM):
            ips = {info[4][0] for info in socket.getaddrinfo("localhost", 8088, type=socket.SOCK_STREAM)}
            if "127.0.0.1" in ips:
                with self.assertRaises(OutOfScopeError) as ctx:
                    scope2.check_host("localhost", 8088)
                self.assertIn("excluded", ctx.exception.reason)

    def test_exclude_hostname_blocks_matching_ip(self):
        # Exclusions written as hostnames also apply to targets resolving to the same IP.
        scope = make_scope(targets=["127.0.0.1"], exclude=["localhost"])
        with self.assertRaises(OutOfScopeError) as ctx:
            scope.check_host("127.0.0.1", 8088)
        self.assertIn("excluded", ctx.exception.reason)

    def test_mixed_in_and_out_of_scope_resolution_is_refused(self):
        def fake_getaddrinfo(host, port, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.55", port)),
            ]

        scope = make_scope(targets=["127.0.0.1"])
        with mock.patch("sentinel.scope.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            with self.assertRaises(OutOfScopeError) as ctx:
                scope.check_host("mixed.example", 8088)
        self.assertIn("192.0.2.55", ctx.exception.reason)
        self.assertIn("not covered", ctx.exception.reason)

    def test_dns_failure_is_refused_and_never_allowed(self):
        scope = make_scope(targets=["127.0.0.1"])
        with mock.patch("sentinel.scope.socket.getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")):
            with self.assertRaises(OutOfScopeError) as ctx:
                scope.check_host("nope.invalid", 8088)
        self.assertIn("DNS resolution failed", ctx.exception.reason)

    def test_hostname_allow_rule_requires_all_addresses(self):
        def fake_getaddrinfo(host, port, *args, **kwargs):
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.2", port)),
            ]

        scope = make_scope(targets=["app.internal"], ports=[8088])
        with mock.patch("sentinel.scope.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            auth = scope.check_host("app.internal", 8088)
        # Declaring a hostname authorises that hostname; excludes can still veto either IP.
        self.assertEqual(auth.ips, ("127.0.0.1", "127.0.0.2"))
        scope_excluded = make_scope(targets=["app.internal"], ports=[8088], exclude=["127.0.0.2"])
        with mock.patch("sentinel.scope.socket.getaddrinfo", side_effect=fake_getaddrinfo):
            with self.assertRaises(OutOfScopeError):
                scope_excluded.check_host("app.internal", 8088)


class ScopeConfigTests(unittest.TestCase):
    def test_authorization_gate_requires_nonempty_authorized_by(self):
        for value in (None, "", "   "):
            data = {"targets": ["127.0.0.1"], "ports": [8088]}
            if value is not None:
                data["authorized_by"] = value
            scope = Scope(data)
            with self.assertRaises(ScopeError) as ctx:
                scope.validate_for_run()
            self.assertIn("Authorization gate refused", str(ctx.exception))
            self.assertIn("authorized_by", str(ctx.exception))
        make_scope().validate_for_run()

    def test_invalid_config_rejected(self):
        bad = [
            {},
            {"targets": []},
            {"targets": "127.0.0.1"},
            {"targets": ["127.0.0.1"], "ports": []},
            {"targets": ["127.0.0.1"], "ports": [70000]},
            {"targets": ["127.0.0.1"], "exclude": "127.0.0.2"},
            {"targets": ["127.0.0.1"], "rate_limit": 0},
            {"targets": ["127.0.0.1"], "rate_limit": "fast"},
            {"targets": ["127.0.0.1"], "max_threads": 0},
            {"targets": ["127.0.0.1"], "max_threads": True},
            {"targets": ["ftp://127.0.0.1"]},
            {"targets": ["127.0.0.1"], "authorized_by": 42},
            {"targets": ["not a cidr/24"]},
        ]
        for data in bad:
            with self.subTest(data=data):
                with self.assertRaises(ScopeError):
                    Scope(data)

    def test_from_file_json_and_yaml_lite(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_path = Path(tmp) / "scope.json"
            json_path.write_text(
                '{"targets":["127.0.0.1"],"ports":[8088],"authorized_by":"Tester"}', encoding="utf-8"
            )
            scope = Scope.from_file(json_path)
            self.assertEqual(scope.targets_raw, ["127.0.0.1"])
            self.assertEqual(scope.authorized_by, "Tester")
            self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])

            yaml_path = Path(tmp) / "scope.yaml"
            yaml_path.write_text(
                "# comment\n"
                "targets:\n"
                "  - http://127.0.0.1:8088  # inline comment\n"
                "  - 127.0.0.1\n"
                "exclude:\n"
                "  - 127.0.0.1:9000\n"
                "ports: [8088, 8443]\n"
                "rate_limit: 12.5\n"
                "max_threads: 3\n"
                "authorized_by: 'Jane Doe (CISO)'\n"
                "engagement: Local lab\n",
                encoding="utf-8",
            )
            scope = Scope.from_file(yaml_path)
            self.assertEqual(scope.targets_raw, ["http://127.0.0.1:8088", "127.0.0.1"])
            self.assertEqual(scope.ports, [8088, 8443])
            self.assertEqual(scope.rate_limit, 12.5)
            self.assertEqual(scope.authorized_by, "Jane Doe (CISO)")
            self.assertEqual(scope.engagement, "Local lab")
            self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])
            self.assertFalse(scope.is_allowed("127.0.0.1", 9000)[0])

    def test_missing_and_malformed_scope_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ScopeError):
                Scope.from_file(Path(tmp) / "missing.json")
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ScopeError):
                Scope.from_file(bad)

    def test_parse_yaml_lite_basics(self):
        data = parse_yaml_lite("a: 1\nb:\n  - x\n  - y\nc: true\nd: [1, 2]\n")
        self.assertEqual(data, {"a": 1, "b": ["x", "y"], "c": True, "d": [1, 2]})
        with self.assertRaises(ScopeError):
            parse_yaml_lite("a:\n  nested: value\n")

    def test_parse_yaml_lite_quoted_scalars_apostrophes_and_numbers(self):
        data = parse_yaml_lite(
            "authorized_by: 'O''Brien, Platform team'\n"
            "engagement: \"phase 1: \\\"smoke\\\"\\tlab\"\n"
            "note: Don't touch this # trailing comment\n"
            "budget: 1.0e-1\n"
            "grace: .5\n"
            "targets:\n"
            "  - 'host # literal' # real comment\n"
        )
        self.assertEqual(data["authorized_by"], "O'Brien, Platform team")
        self.assertEqual(data["engagement"], 'phase 1: "smoke"\tlab')
        self.assertEqual(data["note"], "Don't touch this")
        self.assertEqual(data["budget"], 0.1)
        self.assertEqual(data["grace"], 0.5)
        self.assertEqual(data["targets"], ["host # literal"])
        for bad in ('note: "dangling \\', 'note: "bad \\q escape"', 'note: "\\uD800"'):
            with self.subTest(bad=bad):
                with self.assertRaises(ScopeError):
                    parse_yaml_lite(bad + "\n")

    def test_parse_yaml_lite_indentless_lists_and_document_markers(self):
        # PyYAML's default block style puts sequence items at column 0 and
        # dump() output can start with a "---" marker.
        data = parse_yaml_lite(
            "---\n"
            "targets:\n"
            "- https://127.0.0.1:8443\n"
            "- 127.0.0.1\n"
            "exclude:\n"
            "- 127.0.0.1:9000\n"
            "ports:\n"
            "- 8443\n"
            "authorized_by: Platform team\n"
            "...\n"
        )
        self.assertEqual(
            data,
            {
                "targets": ["https://127.0.0.1:8443", "127.0.0.1"],
                "exclude": ["127.0.0.1:9000"],
                "ports": [8443],
                "authorized_by": "Platform team",
            },
        )
        with self.assertRaises(ScopeError):
            parse_yaml_lite("authorized_by: someone\n- orphan\n")

    def test_from_file_yaml_lite_indentless_sequence(self):
        with tempfile.TemporaryDirectory() as tmp:
            yaml_path = Path(tmp) / "scope.yaml"
            yaml_path.write_text(
                "---\n"
                "targets:\n"
                "- 127.0.0.1\n"
                "- http://127.0.0.1:8088/app\n"
                "ports:\n"
                "- 8088\n"
                "authorized_by: Tester\n",
                encoding="utf-8",
            )
            scope = Scope.from_file(yaml_path)
            self.assertEqual(scope.targets_raw, ["127.0.0.1", "http://127.0.0.1:8088/app"])
            self.assertEqual(scope.ports, [8088])
            self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])
            self.assertFalse(scope.is_allowed("127.0.0.2", 8088)[0])

    def test_parse_scope_text_rejects_non_object(self):
        with self.assertRaises(ScopeError):
            parse_scope_text("[1, 2, 3]")

    def test_endpoint_expansion(self):
        scope = make_scope(targets=["http://127.0.0.1:8088/app", "127.0.0.0/30"], ports=[80, 443])
        endpoints = scope.endpoints()
        urls = [endpoint for endpoint in endpoints if endpoint.scheme_hint == "http"]
        self.assertEqual(len(urls), 1)
        self.assertEqual(urls[0].host, "127.0.0.1")
        self.assertEqual(urls[0].ports, (8088,))
        self.assertEqual(urls[0].path, "/app")
        cidr_hosts = [endpoint.host for endpoint in endpoints if endpoint.via_cidr]
        self.assertEqual(cidr_hosts, ["127.0.0.1", "127.0.0.2"])
        self.assertTrue(all(endpoint.ports == (80, 443) for endpoint in endpoints if endpoint.via_cidr))

    def test_cidr_expansion_limit(self):
        scope = make_scope(targets=["10.0.0.0/16"], max_hosts=10)
        with self.assertRaises(ScopeError) as ctx:
            scope.endpoints()
        self.assertIn("max_hosts", str(ctx.exception))

    def test_quick_scope_construction(self):
        scope = quick_scope("http://127.0.0.1:8088", None)
        self.assertEqual(scope.targets_raw, ["http://127.0.0.1:8088"])
        self.assertEqual(scope.ports, [8088])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8088)[0])
        self.assertFalse(scope.is_allowed("127.0.0.1", 8089)[0])

        scope = quick_scope("127.0.0.1", "8088,8443")
        self.assertEqual(scope.targets_raw, ["127.0.0.1"])
        self.assertEqual(scope.ports, [8088, 8443])
        self.assertTrue(scope.is_allowed("127.0.0.1", 8443)[0])

        scope = quick_scope("127.0.0.1:8088", None)
        self.assertEqual(scope.targets_raw, ["127.0.0.1:8088"])
        self.assertEqual(scope.ports, [8088])
        self.assertFalse(scope.is_allowed("127.0.0.1", 8089)[0])

        with self.assertRaises(ScopeError):
            quick_scope("127.0.0.1", "abc")
        with self.assertRaises(ScopeError):
            quick_scope("ftp://127.0.0.1")


class RequesterScopeTests(unittest.TestCase):
    def test_refused_request_is_logged_and_never_opens_a_socket(self):
        scope = make_scope(targets=["127.0.0.1:8088"])
        audit = AuditLog()
        requester = Requester(scope, audit)
        with mock.patch("sentinel.requester.socket.create_connection", side_effect=AssertionError("socket opened")):
            with mock.patch("sentinel.scope.socket.getaddrinfo", wraps=socket.getaddrinfo):
                with self.assertRaises(OutOfScopeError):
                    requester.request("GET", "http://127.0.0.1:8089/admin")
        self.assertEqual(len(audit.entries), 1)
        entry = audit.entries[0]
        self.assertEqual(entry["kind"], "http")
        self.assertEqual(entry["decision"], "denied")
        self.assertEqual(entry["status"], "refused")
        self.assertEqual(entry["host"], "127.0.0.1")
        self.assertEqual(entry["port"], 8089)
        self.assertIn("not covered by any allow rule", entry["error"])

    def test_excluded_request_is_logged_and_refused(self):
        scope = make_scope(targets=["127.0.0.1:8088"], exclude=["127.0.0.1:8088"])
        audit = AuditLog()
        requester = Requester(scope, audit)
        with mock.patch("sentinel.requester.socket.create_connection", side_effect=AssertionError("socket opened")):
            with self.assertRaises(OutOfScopeError):
                requester.request("GET", "http://127.0.0.1:8088/")
        entry = audit.entries[-1]
        self.assertEqual(entry["decision"], "denied")
        self.assertIn("exclud", entry["error"])

    def test_method_allowlist_blocks_delete_and_logs(self):
        scope = make_scope()
        audit = AuditLog()
        requester = Requester(scope, audit)
        with self.assertRaises(MethodNotAllowedError):
            requester.request("DELETE", "http://127.0.0.1:8088/")
        entry = audit.entries[-1]
        self.assertEqual(entry["decision"], "denied")
        self.assertIn("allowlist", entry["error"])

    def test_dns_and_tcp_refusals_are_logged(self):
        scope = make_scope(targets=["127.0.0.1:8088"])
        audit = AuditLog()
        requester = Requester(scope, audit)
        with self.assertRaises(OutOfScopeError):
            requester.resolve("127.0.0.1", 9999, purpose="unit")
        self.assertEqual(audit.entries[-1]["kind"], "dns")
        self.assertEqual(audit.entries[-1]["decision"], "denied")
        with self.assertRaises(OutOfScopeError):
            requester.tcp_probe("127.0.0.1", 9999, purpose="unit")
        self.assertEqual(audit.entries[-1]["kind"], "tcp")
        self.assertEqual(audit.entries[-1]["decision"], "denied")

    def test_invalid_url_and_forbidden_headers_are_logged_denials(self):
        scope = make_scope()
        audit = AuditLog()
        requester = Requester(scope, audit)
        with self.assertRaises(OutOfScopeError):
            requester.request("GET", "ftp://127.0.0.1:8088/")
        self.assertEqual(audit.entries[-1]["decision"], "denied")
        self.assertIn("unsupported URL scheme", audit.entries[-1]["error"])
        with self.assertRaises(OutOfScopeError):
            requester.request("GET", "http://user:pass@127.0.0.1:8088/")
        self.assertEqual(audit.entries[-1]["decision"], "denied")
        from sentinel.requester import RequestError

        with self.assertRaises(RequestError):
            requester.request("GET", "http://127.0.0.1:8088/", headers={"Host": "evil.example"})
        self.assertEqual(audit.entries[-1]["decision"], "denied")


if __name__ == "__main__":
    unittest.main()

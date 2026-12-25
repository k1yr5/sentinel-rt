import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from sentinel.planners import (
    DEFAULT_BASE_URLS,
    LLMConfig,
    LLMError,
    LLMHTTPClient,
    LLMPlanner,
    PlannerError,
    RulePlanner,
    action_options,
    make_planner,
    next_stage_options,
    validate_action,
)
from sentinel.scope import Scope

VALID_RECON = {
    "action": "run_stage",
    "stage": "recon",
    "target": "127.0.0.1",
    "reason": "Establish the scoped attack surface first.",
}


def valid_json(**overrides):
    data = dict(VALID_RECON)
    data.update(overrides)
    return json.dumps(data)


class ScriptedClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def complete(self, system, user):
        self.calls.append({"system": system, "user": user})
        if not self.responses:
            raise AssertionError("ScriptedClient ran out of responses")
        item = self.responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class ConstantClient:
    def __init__(self, response):
        self.response = response
        self.calls = 0

    def complete(self, system, user):
        self.calls += 1
        return self.response


def fresh_state():
    return {"stages_done": [], "stage_summaries": {}, "stage_timings_ms": {}, "planner_decisions": []}


class RulePlannerTests(unittest.TestCase):
    def test_adaptive_branching_and_rule_order(self):
        planner = RulePlanner()
        no_open = {"stages_done": ["recon"], "recon": {"hosts": [{"open_ports": []}]}}
        open_no_web = {
            "stages_done": ["recon"],
            "recon": {"hosts": [{"open_ports": [{"port": 6379}]}]},
        }
        open_web = {
            "stages_done": ["recon", "fingerprint"],
            "recon": {"hosts": [{"open_ports": [{"port": 8088}]}]},
            "fingerprint": {"endpoints": [{"probe_url": "http://127.0.0.1:8088/", "origin": "http://127.0.0.1:8088"}]},
        }
        no_findings = dict(open_web, stages_done=["recon", "fingerprint", "checks"], findings=[])
        with_findings = dict(
            open_web,
            stages_done=["recon", "fingerprint", "checks"],
            findings=[{"id": "F-001", "title": "x"}],
        )
        proved = dict(with_findings, stages_done=["recon", "fingerprint", "checks", "prove"])
        done = dict(proved, stages_done=["recon", "fingerprint", "checks", "prove", "report"])

        cases = [
            (fresh_state(), ["recon"], "recon"),
            (no_open, ["report"], "report"),
            (open_no_web, ["fingerprint"], "fingerprint"),
            (open_web, ["checks"], "checks"),
            (no_findings, ["report"], "report"),
            (with_findings, ["prove"], "prove"),
            (proved, ["report"], "report"),
            (done, [], None),
        ]
        for state, expected_options, expected_stage in cases:
            with self.subTest(expected_stage=expected_stage, done=state["stages_done"]):
                options = next_stage_options(state)
                self.assertEqual(options, expected_options)
                if expected_stage is None:
                    continue
                decision = planner.decide(state, {"stages": options, "targets": []})
                self.assertEqual(decision.source, "rule")
                self.assertEqual(decision.stage, expected_stage)
                self.assertIsNone(decision.target)
                self.assertTrue(decision.reason)

        # Branch-specific reasons are explicit and deterministic.
        report_no_open = planner.decide(no_open, {"stages": ["report"], "targets": []})
        self.assertIn("No open ports", report_no_open.reason)
        report_no_findings = planner.decide(no_findings, {"stages": ["report"], "targets": []})
        self.assertIn("no findings", report_no_findings.reason)
        report_proved = planner.decide(proved, {"stages": ["report"], "targets": []})
        self.assertIn("fresh evidence", report_proved.reason)
        prove_decision = planner.decide(with_findings, {"stages": ["prove"], "targets": []})
        self.assertIn("1 finding(s)", prove_decision.reason)

    def test_rule_planner_errors_without_options(self):
        with self.assertRaises(PlannerError):
            RulePlanner().decide(fresh_state(), {"stages": [], "targets": []})

    def test_action_options_include_scope_and_discovered_targets(self):
        scope = Scope({"targets": ["http://127.0.0.1:8088"], "ports": [8088], "authorized_by": "T"})
        state = {
            "stages_done": ["recon", "fingerprint"],
            "recon": {"hosts": [{"host": "127.0.0.1", "open_ports": [{"port": 8088}]}]},
            "fingerprint": {
                "endpoints": [
                    {"probe_url": "http://127.0.0.1:8088/", "origin": "http://127.0.0.1:8088"}
                ]
            },
        }
        options = action_options(state, scope)
        self.assertEqual(options["stages"], ["checks"])
        self.assertIn("http://127.0.0.1:8088", options["targets"])
        self.assertIn("127.0.0.1:8088", options["targets"])
        self.assertIn("http://127.0.0.1:8088/", options["targets"])
        self.assertEqual(options["completed"], ["recon", "fingerprint"])


class ActionSchemaTests(unittest.TestCase):
    def setUp(self):
        self.options = {"stages": ["recon"], "targets": ["127.0.0.1", "http://127.0.0.1:8088"]}

    def test_valid_actions(self):
        action, error = validate_action(valid_json(), self.options)
        self.assertIsNone(error)
        self.assertEqual(action["stage"], "recon")
        self.assertEqual(action["target"], "127.0.0.1")
        action, error = validate_action(valid_json(target=None, reason="  spaced reason  "), self.options)
        self.assertIsNone(error)
        self.assertIsNone(action["target"])
        self.assertEqual(action["reason"], "spaced reason")

    def test_invalid_outputs_are_rejected_with_specific_errors(self):
        base = dict(VALID_RECON)
        cases = [
            ("", "empty"),
            ("not json at all", "invalid JSON"),
            ("```json\n" + json.dumps(base) + "\n```", "invalid JSON"),
            ("[]", "expected a JSON object"),
            (json.dumps({k: v for k, v in base.items() if k != "reason"}), "missing required field"),
            (json.dumps(dict(base, extra="nope")), "unexpected field"),
            (json.dumps(dict(base, action="run_checks")), "literal string 'run_stage'"),
            (json.dumps(dict(base, stage="checks")), "field 'stage' must be one of"),
            (json.dumps(dict(base, target="10.0.0.1")), "field 'target' must be null or one of"),
            (json.dumps(dict(base, target=123)), "field 'target' must be null or a string"),
            (json.dumps(dict(base, reason="")), "non-empty string"),
            (json.dumps(dict(base, reason="x" * 241)), "at most 240 characters"),
            (json.dumps(dict(base, stage=["recon"])), "field 'stage' must be one of"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw[:80]):
                action, error = validate_action(raw, self.options)
                self.assertIsNone(action)
                self.assertIn(expected, error)


class LLMPlannerTests(unittest.TestCase):
    def setUp(self):
        self.options = {"stages": ["recon"], "targets": ["127.0.0.1", "http://127.0.0.1:8088"]}
        self.rule = RulePlanner()

    def test_valid_first_response(self):
        client = ScriptedClient([valid_json(target="http://127.0.0.1:8088")])
        planner = LLMPlanner(client, rule=self.rule)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "llm")
        self.assertEqual(decision.stage, "recon")
        self.assertEqual(decision.target, "http://127.0.0.1:8088")
        self.assertIsNone(decision.error)
        self.assertEqual(decision.attempts, [])
        self.assertEqual(len(client.calls), 1)
        self.assertIn("allowed_stages", client.calls[0]["user"])
        self.assertIn("127.0.0.1", client.calls[0]["user"])
        log = decision.to_log(1, "llm")
        self.assertEqual(log["planner"], "llm")
        self.assertEqual(log["source"], "llm")
        self.assertEqual(log["step"], 1)
        self.assertIsNone(log["error"])

    def test_invalid_json_is_repaired_on_second_attempt(self):
        client = ScriptedClient(["Recon first, obviously.", valid_json(target=None)])
        planner = LLMPlanner(client, rule=self.rule)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "llm_repair")
        self.assertEqual(decision.stage, "recon")
        self.assertIsNone(decision.error)
        self.assertEqual(len(decision.attempts), 1)
        self.assertEqual(decision.attempts[0]["attempt"], 1)
        self.assertIn("invalid JSON", decision.attempts[0]["error"])
        self.assertEqual(len(client.calls), 2)
        repair_prompt = client.calls[1]["user"]
        self.assertIn("previous response was rejected", repair_prompt)
        self.assertIn("invalid JSON", repair_prompt)
        self.assertIn("Recon first, obviously.", repair_prompt)

    def test_invalid_schema_then_valid_is_repaired(self):
        extras = json.dumps(dict(VALID_RECON, confidence="high"))
        # First invalid (extra field), second invalid (out-of-scope target), third valid needs two repairs.
        client = ScriptedClient([extras, valid_json(target="10.9.9.9"), valid_json(target="127.0.0.1")])
        planner = LLMPlanner(client, rule=self.rule, max_repairs=2)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "llm_repair")
        self.assertEqual(decision.target, "127.0.0.1")
        self.assertEqual(len(decision.attempts), 2)
        self.assertIn("unexpected field", decision.attempts[0]["error"])
        self.assertIn("field 'target'", decision.attempts[1]["error"])
        self.assertEqual(len(client.calls), 3)

    def test_invalid_twice_falls_back_to_rule_plan(self):
        client = ScriptedClient(
            [
                json.dumps(dict(VALID_RECON, stage="report")),  # disallowed stage
                "still not json",
            ]
        )
        planner = LLMPlanner(client, rule=self.rule)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "fallback")
        self.assertEqual(decision.stage, "recon")
        self.assertIsNone(decision.target)
        self.assertEqual(decision.reason, self.rule.decide(fresh_state(), self.options).reason)
        self.assertIn("invalid LLM planner output after repair", decision.error)
        self.assertIn("attempt 1", decision.error)
        self.assertIn("attempt 2", decision.error)
        self.assertEqual(len(decision.attempts), 2)
        self.assertEqual(decision.raw_response, "still not json")
        self.assertEqual(len(client.calls), 2)
        log = decision.to_log(3, "llm")
        self.assertEqual(log["source"], "fallback")
        self.assertTrue(log["error"])

    def test_transport_error_falls_back_immediately(self):
        client = ScriptedClient([LLMError("connection refused")])
        planner = LLMPlanner(client, rule=self.rule)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "fallback")
        self.assertEqual(decision.stage, "recon")
        self.assertIn("LLM request failed: connection refused", decision.error)
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(decision.attempts, [])

    def test_unexpected_client_exception_falls_back(self):
        client = ScriptedClient([RuntimeError("socket exploded")])
        decision = LLMPlanner(client, rule=self.rule).decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "fallback")
        self.assertIn("LLM client error: socket exploded", decision.error)

    def test_transport_error_during_repair_falls_back_with_attempts(self):
        client = ScriptedClient(["bad output", LLMError("timeout during repair")])
        planner = LLMPlanner(client, rule=self.rule)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "fallback")
        self.assertIn("LLM request failed: timeout during repair", decision.error)
        self.assertEqual(len(decision.attempts), 1)
        self.assertEqual(len(client.calls), 2)

    def test_zero_repairs_falls_back_after_one_bad_call(self):
        client = ConstantClient("{bad")
        planner = LLMPlanner(client, rule=self.rule, max_repairs=0)
        decision = planner.decide(fresh_state(), self.options)
        self.assertEqual(decision.source, "fallback")
        self.assertEqual(client.calls, 1)

    def test_llm_only_offered_allowed_stages(self):
        state = {
            "stages_done": ["recon", "fingerprint", "checks"],
            "recon": {"hosts": [{"host": "127.0.0.1", "open_ports": [{"port": 8088}]}], "summary": {}},
            "fingerprint": {"endpoints": [{"probe_url": "http://127.0.0.1:8088/", "origin": "http://127.0.0.1:8088", "scheme": "http", "status": 200}]},
            "findings": [{"id": "F-001", "title": "x", "severity": "High", "cvss": {"base_score": 7.5}}],
        }
        options = {"stages": next_stage_options(state), "targets": ["http://127.0.0.1:8088/"]}
        self.assertEqual(options["stages"], ["prove"])
        client = ConstantClient(valid_json(stage="report", target="http://127.0.0.1:8088/"))
        decision = LLMPlanner(client, rule=self.rule, max_repairs=0).decide(state, options)
        self.assertEqual(decision.source, "fallback")
        self.assertEqual(decision.stage, "prove")
        self.assertIn("field 'stage' must be one of ['prove']", decision.error)


class _LLMStubHandler(BaseHTTPRequestHandler):
    requests = []
    status = 200
    payload = {}

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            body = None
        type(self).requests.append(
            {
                "path": self.path,
                "headers": {key.lower(): value for key, value in self.headers.items()},
                "body": body,
            }
        )
        data = json.dumps(type(self).payload).encode("utf-8")
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class LLMHTTPClientTests(unittest.TestCase):
    def setUp(self):
        _LLMStubHandler.requests = []
        _LLMStubHandler.status = 200
        _LLMStubHandler.payload = {}
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _LLMStubHandler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        )
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_openai_compatible_request_and_parse(self):
        _LLMStubHandler.payload = {"choices": [{"message": {"content": valid_json()}}]}
        config = LLMConfig(
            provider="openai",
            model="gpt-test",
            base_url=f"http://127.0.0.1:{self.port}/v1/",
            api_key="sk-test",
            timeout=5,
        )
        client = LLMHTTPClient(config)
        text = client.complete("SYSTEM PROMPT", "USER PROMPT")
        self.assertEqual(json.loads(text)["stage"], "recon")
        recorded = _LLMStubHandler.requests[-1]
        self.assertEqual(recorded["path"], "/v1/chat/completions")
        self.assertEqual(recorded["headers"]["authorization"], "Bearer sk-test")
        body = recorded["body"]
        self.assertEqual(body["model"], "gpt-test")
        self.assertEqual(body["temperature"], 0)
        self.assertEqual(body["response_format"], {"type": "json_object"})
        self.assertEqual(body["messages"][0], {"role": "system", "content": "SYSTEM PROMPT"})
        self.assertEqual(body["messages"][1], {"role": "user", "content": "USER PROMPT"})

    def test_anthropic_request_and_parse(self):
        _LLMStubHandler.payload = {
            "content": [{"type": "text", "text": valid_json(target=None)}],
            "stop_reason": "end_turn",
        }
        config = LLMConfig(
            provider="anthropic",
            model="claude-test",
            base_url=f"http://127.0.0.1:{self.port}",
            api_key="ak-test",
            timeout=5,
        )
        text = LLMHTTPClient(config).complete("SYSTEM PROMPT", "USER PROMPT")
        self.assertEqual(json.loads(text)["stage"], "recon")
        recorded = _LLMStubHandler.requests[-1]
        self.assertEqual(recorded["path"], "/v1/messages")
        self.assertEqual(recorded["headers"]["x-api-key"], "ak-test")
        self.assertEqual(recorded["headers"]["anthropic-version"], "2023-06-01")
        body = recorded["body"]
        self.assertEqual(body["model"], "claude-test")
        self.assertEqual(body["system"], "SYSTEM PROMPT")
        self.assertEqual(body["messages"], [{"role": "user", "content": "USER PROMPT"}])
        self.assertGreater(body["max_tokens"], 0)

    def test_ollama_request_and_parse(self):
        _LLMStubHandler.payload = {"message": {"role": "assistant", "content": valid_json()}, "done": True}
        config = LLMConfig(
            provider="ollama",
            model="qwen-test",
            base_url=f"http://127.0.0.1:{self.port}",
            api_key="",
            timeout=5,
        )
        text = LLMHTTPClient(config).complete("SYSTEM PROMPT", "USER PROMPT")
        self.assertEqual(json.loads(text)["stage"], "recon")
        recorded = _LLMStubHandler.requests[-1]
        self.assertEqual(recorded["path"], "/api/chat")
        body = recorded["body"]
        self.assertEqual(body["model"], "qwen-test")
        self.assertFalse(body["stream"])
        self.assertEqual(body["format"], "json")
        self.assertEqual(body["messages"][0]["role"], "system")
        self.assertEqual(body["options"]["temperature"], 0)

    def test_http_error_and_malformed_payload_raise_llm_error(self):
        _LLMStubHandler.status = 500
        _LLMStubHandler.payload = {"error": "upstream exploded"}
        config = LLMConfig(provider="openai", model="m", base_url=f"http://127.0.0.1:{self.port}/v1", api_key="k", timeout=5)
        with self.assertRaises(LLMError) as ctx:
            LLMHTTPClient(config).complete("s", "u")
        self.assertIn("HTTP 500", str(ctx.exception))
        self.assertIn("upstream exploded", str(ctx.exception))

        _LLMStubHandler.status = 200
        _LLMStubHandler.payload = {"choices": []}
        with self.assertRaises(LLMError) as ctx:
            LLMHTTPClient(config).complete("s", "u")
        self.assertIn("malformed openai response", str(ctx.exception))

    def test_openai_planner_end_to_end_with_stub(self):
        _LLMStubHandler.payload = {"choices": [{"message": {"content": valid_json(target="127.0.0.1")}}]}
        config = LLMConfig(provider="openai", model="m", base_url=f"http://127.0.0.1:{self.port}/v1", api_key="k", timeout=5)
        planner = LLMPlanner(LLMHTTPClient(config), rule=RulePlanner())
        options = {"stages": ["recon"], "targets": ["127.0.0.1"]}
        decision = planner.decide(fresh_state(), options)
        self.assertEqual(decision.source, "llm")
        self.assertEqual(decision.stage, "recon")
        self.assertEqual(decision.target, "127.0.0.1")

    def test_missing_default_api_key_fails_without_network(self):
        config = LLMConfig(provider="openai", model="m", base_url=DEFAULT_BASE_URLS["openai"], api_key="", timeout=1)
        with self.assertRaises(LLMError) as ctx:
            LLMHTTPClient(config).complete("s", "u")
        self.assertIn("no API key configured", str(ctx.exception))

    def test_config_from_env(self):
        cfg = LLMConfig.from_env({})
        self.assertEqual(cfg.provider, "openai")
        self.assertEqual(cfg.base_url, "https://api.openai.com/v1")
        self.assertEqual(cfg.model, "gpt-4o-mini")
        self.assertEqual(cfg.api_key, "")

        cfg = LLMConfig.from_env(
            {
                "SENTINEL_LLM_PROVIDER": "anthropic",
                "ANTHROPIC_API_KEY": "ak",
                "SENTINEL_LLM_MODEL": "claude-custom",
                "SENTINEL_LLM_BASE_URL": "https://proxy.example/v1/",
                "SENTINEL_LLM_TIMEOUT": "12.5",
            }
        )
        self.assertEqual(cfg.provider, "anthropic")
        self.assertEqual(cfg.api_key, "ak")
        self.assertEqual(cfg.model, "claude-custom")
        self.assertEqual(cfg.base_url, "https://proxy.example/v1")
        self.assertEqual(cfg.timeout, 12.5)
        self.assertEqual(cfg.endpoint_for("anthropic"), "https://proxy.example/v1/messages")

        cfg = LLMConfig.from_env({"SENTINEL_LLM_PROVIDER": "ollama", "SENTINEL_LLM_MODEL": "llama3.1:8b"})
        self.assertEqual(cfg.provider, "ollama")
        self.assertEqual(cfg.base_url, "http://127.0.0.1:11434")
        self.assertEqual(cfg.endpoint_for("ollama"), "http://127.0.0.1:11434/api/chat")

        with self.assertRaises(PlannerError):
            LLMConfig.from_env({"SENTINEL_LLM_PROVIDER": "unknown"})
        with self.assertRaises(PlannerError):
            LLMConfig.from_env({"SENTINEL_LLM_TIMEOUT": "never"})
        with self.assertRaises(PlannerError):
            LLMConfig.from_env({"SENTINEL_LLM_BASE_URL": "ftp://example"})

    def test_make_planner(self):
        self.assertIsInstance(make_planner("rule"), RulePlanner)
        llm = make_planner("llm", env={"SENTINEL_LLM_PROVIDER": "ollama", "SENTINEL_LLM_MODEL": "m"})
        self.assertIsInstance(llm, LLMPlanner)
        with self.assertRaises(PlannerError):
            make_planner("magic")


if __name__ == "__main__":
    unittest.main()

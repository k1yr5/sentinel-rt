"""Planners: deterministic offline rule planner and strict-schema LLM adapter.

The LLM planner never touches the target network. It only chooses the next stage
(and an optional focus target) as JSON matching a strict schema. Invalid JSON or
schema violations trigger one repair attempt, then fall back to the rule planner.
All decisions, including failures, are logged in the report.
"""

from __future__ import annotations

import json
import math
import os
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Tuple

from .util import truncate


class PlannerError(Exception):
    """Planner configuration or protocol error."""


class LLMError(PlannerError):
    """LLM transport/response error."""


@dataclass
class Decision:
    source: str
    stage: str
    target: Optional[str]
    reason: str
    raw_response: Optional[str] = None
    error: Optional[str] = None
    attempts: List[Dict[str, Any]] = field(default_factory=list)

    def to_log(self, step: int, planner_name: str) -> Dict[str, Any]:
        return {
            "step": step,
            "planner": planner_name,
            "source": self.source,
            "stage": self.stage,
            "target": self.target,
            "reason": self.reason,
            "error": self.error,
            "raw_response": self.raw_response,
            "attempts": self.attempts,
        }


# --------------------------------------------------------------------- options
def next_stage_options(state: Dict[str, Any]) -> List[str]:
    """Allowed next stages given current state. The rule planner takes [0]."""
    done = set(state.get("stages_done") or [])
    if "recon" not in done:
        return ["recon"]
    hosts = (state.get("recon") or {}).get("hosts") or []
    open_count = sum(len(host.get("open_ports") or []) for host in hosts)
    if open_count == 0:
        # Adaptive branch: nothing is listening, so skip fingerprint/checks/prove.
        return [] if "report" in done else ["report"]
    if "fingerprint" not in done:
        return ["fingerprint"]
    if "checks" not in done:
        return ["checks"]
    findings = state.get("findings") or []
    if findings and "prove" not in done:
        return ["prove"]
    if "report" not in done:
        # Adaptive branch when checks produced nothing: skip prove.
        return ["report"]
    return []


def action_options(state: Dict[str, Any], scope: Any) -> Dict[str, Any]:
    """Stages and focus targets the planner may choose from."""
    targets: List[str] = []

    def add(target: str) -> None:
        if target and target not in targets:
            targets.append(target)

    for raw in scope.targets_raw:
        add(raw)
    for host in (state.get("recon") or {}).get("hosts") or []:
        for open_port in host.get("open_ports") or []:
            add(f"{host['host']}:{open_port['port']}")
    for endpoint in (state.get("fingerprint") or {}).get("endpoints") or []:
        add(endpoint["probe_url"])
        add(endpoint["origin"])
    return {
        "stages": next_stage_options(state),
        "targets": targets,
        "completed": list(state.get("stages_done") or []),
    }


def state_brief(state: Dict[str, Any]) -> Dict[str, Any]:
    recon = (state.get("recon") or {}).get("summary") or {}
    fingerprint = state.get("fingerprint") or {}
    endpoints = fingerprint.get("endpoints") or []
    findings = state.get("findings") or []
    prove = state.get("prove") or {}
    return {
        "completed_stages": list(state.get("stages_done") or []),
        "recon": recon,
        "web_endpoints": [
            {
                "url": endpoint.get("probe_url"),
                "scheme": endpoint.get("scheme"),
                "status": endpoint.get("status"),
                "title": endpoint.get("title"),
                "server": endpoint.get("server"),
            }
            for endpoint in endpoints
        ],
        "checks_skipped": (state.get("checks") or {}).get("skipped") or [],
        "findings_so_far": [
            {
                "id": finding.get("id"),
                "severity": finding.get("severity"),
                "score": finding.get("cvss", {}).get("base_score"),
                "title": finding.get("title"),
            }
            for finding in findings
        ],
        "prove": (
            {"requested": prove.get("evidence_count"), "reproduced": prove.get("reproduced")}
            if prove
            else None
        ),
    }


# ---------------------------------------------------------------- rule planner
class RulePlanner:
    """Offline deterministic planner with adaptive branches based on findings."""

    name = "rule"

    def decide(self, state: Dict[str, Any], options: Dict[str, Any]) -> Decision:
        stages = options.get("stages") or []
        if not stages:
            raise PlannerError("rule planner has no allowed stage to choose")
        stage = stages[0]
        done = set(state.get("stages_done") or [])
        hosts = (state.get("recon") or {}).get("hosts") or []
        open_count = sum(len(host.get("open_ports") or []) for host in hosts)
        web_count = len((state.get("fingerprint") or {}).get("endpoints") or [])
        findings = state.get("findings") or []

        if stage == "recon":
            reason = "Start with scoped DNS resolution and TCP connect discovery to establish the attack surface."
        elif stage == "fingerprint":
            reason = (
                f"{open_count} open port(s) found; fingerprint HTTP headers, titles, technology and TLS "
                "before running checks."
            )
        elif stage == "checks":
            if web_count:
                reason = (
                    f"Fingerprinted {web_count} web endpoint(s) and {open_count} open port(s); "
                    "run the plugin registry and dangerous-port mapping."
                )
            else:
                reason = (
                    f"Fingerprinted {open_count} open port(s) with no HTTP endpoints; run registry "
                    "checks to evaluate the dangerous-port mapping."
                )
        elif stage == "prove":
            reason = (
                f"{len(findings)} finding(s) produced; re-request each finding and capture fresh evidence "
                "before reporting."
            )
        elif stage == "report":
            if open_count == 0:
                reason = "No open ports discovered; adaptive branch skips fingerprint/checks/prove and writes the report."
            elif not findings:
                reason = "Checks produced no findings; adaptive branch skips prove and writes the report."
            elif "prove" in done:
                reason = f"All {len(findings)} finding(s) have fresh evidence; write the report and SHA-256 manifest."
            else:
                reason = "Write the report and SHA-256 manifest."
        else:  # pragma: no cover - defensive
            reason = f"Rule planner selected {stage}."
        return Decision(source="rule", stage=stage, target=None, reason=reason)


# ----------------------------------------------------------------- LLM schema
ACTION_KEYS = {"action", "stage", "target", "reason"}


def validate_action(raw: Any, options: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Strictly validate planner output. Returns (action, None) or (None, error)."""
    allowed_stages = list(options.get("stages") or [])
    allowed_targets = list(options.get("targets") or [])
    if not isinstance(raw, str) or not raw.strip():
        return None, "response was empty; expected a JSON object"
    text = raw.strip()
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON: {exc.msg} at line {exc.lineno} column {exc.colno}"
    if not isinstance(parsed, dict):
        return None, f"expected a JSON object, got {type(parsed).__name__}"
    keys = set(parsed.keys())
    missing = sorted(ACTION_KEYS - keys)
    extra = sorted(keys - ACTION_KEYS)
    if missing:
        return None, f"missing required field(s): {', '.join(missing)}"
    if extra:
        return None, f"unexpected field(s): {', '.join(extra)}"
    if parsed.get("action") != "run_stage":
        return None, f"field 'action' must be the literal string 'run_stage', got {parsed.get('action')!r}"
    stage = parsed.get("stage")
    if not isinstance(stage, str) or stage not in allowed_stages:
        return None, f"field 'stage' must be one of {allowed_stages}, got {stage!r}"
    target = parsed.get("target")
    if target is not None:
        if not isinstance(target, str):
            return None, f"field 'target' must be null or a string, got {type(target).__name__}"
        if target not in allowed_targets:
            return None, f"field 'target' must be null or one of the allowed targets {allowed_targets}, got {target!r}"
    reason = parsed.get("reason")
    if not isinstance(reason, str) or not reason.strip():
        return None, "field 'reason' must be a non-empty string"
    reason = reason.strip()
    if len(reason) > 240:
        return None, f"field 'reason' must be at most 240 characters, got {len(reason)}"
    return {"action": "run_stage", "stage": stage, "target": target, "reason": reason}, None


# ------------------------------------------------------------------ LLM client
DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "ollama": "http://127.0.0.1:11434",
}
DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-3-5-sonnet-20241022",
    "ollama": "qwen2.5:7b",
}
MAX_LLM_RESPONSE_BYTES = 1024 * 1024


@dataclass
class LLMConfig:
    provider: str = "openai"
    model: str = "gpt-4o-mini"
    base_url: str = "https://api.openai.com/v1"
    api_key: str = ""
    timeout: float = 30.0

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "LLMConfig":
        env = os.environ if env is None else env
        provider = (env.get("SENTINEL_LLM_PROVIDER") or "openai").strip().lower()
        if provider not in DEFAULT_BASE_URLS:
            raise PlannerError(
                f"unsupported SENTINEL_LLM_PROVIDER {provider!r}; use openai, anthropic or ollama"
            )
        base_url = (env.get("SENTINEL_LLM_BASE_URL") or DEFAULT_BASE_URLS[provider]).strip().rstrip("/")
        if not (base_url.startswith("http://") or base_url.startswith("https://")):
            raise PlannerError("SENTINEL_LLM_BASE_URL must start with http:// or https://")
        if provider == "anthropic":
            api_key = env.get("SENTINEL_LLM_API_KEY") or env.get("ANTHROPIC_API_KEY") or ""
        elif provider == "openai":
            api_key = env.get("SENTINEL_LLM_API_KEY") or env.get("OPENAI_API_KEY") or ""
        else:
            api_key = env.get("SENTINEL_LLM_API_KEY") or env.get("OLLAMA_API_KEY") or ""
        model = (env.get("SENTINEL_LLM_MODEL") or DEFAULT_MODELS[provider]).strip()
        if not model:
            raise PlannerError("SENTINEL_LLM_MODEL must not be empty")
        raw_timeout = env.get("SENTINEL_LLM_TIMEOUT") or "30"
        try:
            timeout = float(raw_timeout)
        except ValueError as exc:
            raise PlannerError("SENTINEL_LLM_TIMEOUT must be a number of seconds") from exc
        if not math.isfinite(timeout):
            raise PlannerError("SENTINEL_LLM_TIMEOUT must be a finite number of seconds")
        if timeout <= 0:
            raise PlannerError("SENTINEL_LLM_TIMEOUT must be positive")
        return cls(
            provider=provider,
            model=model,
            base_url=base_url,
            api_key=api_key.strip(),
            timeout=timeout,
        )

    def endpoint_for(self, provider: str) -> str:
        base = self.base_url.rstrip("/")
        if provider == "openai":
            if base.endswith("/chat/completions"):
                return base
            return f"{base}/chat/completions"
        if provider == "anthropic":
            if base.endswith("/messages"):
                return base
            if base.endswith("/v1"):
                return f"{base}/messages"
            return f"{base}/v1/messages"
        if provider == "ollama":
            if base.endswith("/api/chat"):
                return base
            return f"{base}/api/chat"
        raise LLMError(f"unsupported provider: {provider}")


class LLMHTTPClient:
    """Thin urllib client for OpenAI-compatible, Anthropic and Ollama APIs (no SDK)."""

    def __init__(self, config: LLMConfig) -> None:
        if config.provider not in DEFAULT_BASE_URLS:
            raise LLMError(f"unsupported provider: {config.provider!r}")
        if not math.isfinite(float(config.timeout)) or float(config.timeout) <= 0:
            raise LLMError("LLM timeout must be a finite positive number of seconds")
        self.config = config

    def build_request(self, system: str, user: str) -> Tuple[str, Dict[str, str], Dict[str, Any]]:
        cfg = self.config
        provider = cfg.provider
        endpoint = cfg.endpoint_for(provider)
        headers: Dict[str, str] = {"Content-Type": "application/json", "Accept": "application/json"}
        if provider == "openai":
            if cfg.api_key:
                headers["Authorization"] = f"Bearer {cfg.api_key}"
            payload: Dict[str, Any] = {
                "model": cfg.model,
                "temperature": 0,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "response_format": {"type": "json_object"},
            }
        elif provider == "anthropic":
            if cfg.api_key:
                headers["x-api-key"] = cfg.api_key
            headers["anthropic-version"] = "2023-06-01"
            payload = {
                "model": cfg.model,
                "max_tokens": 600,
                "temperature": 0,
                "system": system,
                "messages": [{"role": "user", "content": user}],
            }
        else:  # ollama
            if cfg.api_key:
                headers["Authorization"] = f"Bearer {cfg.api_key}"
            payload = {
                "model": cfg.model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": user},
                ],
                "options": {"temperature": 0},
            }
        return endpoint, headers, payload

    def complete(self, system: str, user: str) -> str:
        cfg = self.config
        if (
            cfg.provider in ("openai", "anthropic")
            and not cfg.api_key
            and cfg.base_url.rstrip("/") == DEFAULT_BASE_URLS[cfg.provider]
        ):
            key_name = "OPENAI_API_KEY" if cfg.provider == "openai" else "ANTHROPIC_API_KEY"
            raise LLMError(
                f"no API key configured for {cfg.provider}; set SENTINEL_LLM_API_KEY or {key_name}"
            )
        endpoint, headers, payload = self.build_request(system, user)
        data = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(endpoint, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=cfg.timeout) as response:
                raw = response.read(MAX_LLM_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            try:
                detail = exc.read(600).decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise LLMError(f"LLM endpoint returned HTTP {exc.code}: {detail}".strip()) from exc
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            raise LLMError(f"LLM request failed: {exc}") from exc
        if len(raw) > MAX_LLM_RESPONSE_BYTES:
            raise LLMError("LLM response exceeded maximum size")
        try:
            body = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise LLMError(f"LLM endpoint returned non-JSON body: {exc}") from exc
        return self._extract_text(body)

    def _extract_text(self, body: Any) -> str:
        provider = self.config.provider
        if not isinstance(body, dict):
            raise LLMError("LLM response JSON is not an object")
        try:
            if provider == "openai":
                content = body["choices"][0]["message"]["content"]
                if isinstance(content, list):
                    content = "".join(
                        str(part.get("text", "")) for part in content if isinstance(part, dict)
                    )
                if not isinstance(content, str):
                    raise TypeError("content is not text")
                return content
            if provider == "anthropic":
                blocks = body.get("content")
                if not isinstance(blocks, list):
                    raise TypeError("content is not a list")
                text = "".join(
                    str(block.get("text", ""))
                    for block in blocks
                    if isinstance(block, dict) and block.get("type") == "text"
                )
                if not text:
                    raise TypeError("no text content blocks")
                return text
            # ollama
            message = body.get("message")
            if isinstance(message, dict) and isinstance(message.get("content"), str):
                return message["content"]
            if isinstance(body.get("response"), str):
                return body["response"]
            raise TypeError("missing message.content")
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"malformed {provider} response: {exc}") from exc


# ------------------------------------------------------------------ LLM planner
_SYSTEM_PROMPT = (
    "You are sentinel-rt's planning module for an AUTHORIZED, scope-enforced security assessment. "
    "You do not execute tools or send network traffic; you only choose the next pipeline stage. "
    "The scope engine enforces targets independently of your choices, and every stage runs over all "
    "authorized targets. Pick exactly one stage from allowed_stages. target must be null or exactly "
    "one of allowed_targets and acts as the focus hint for the decision. Never invent stages, "
    "targets or fields. Reply with ONE JSON object and nothing else, exactly matching this schema: "
    '{"action":"run_stage","stage":"<allowed stage>","target":<allowed target or null>,'
    '"reason":"<one short sentence, max 240 characters>"}'
)


class LLMPlanner:
    """Strict-schema LLM planner with one repair attempt and rule fallback."""

    name = "llm"

    def __init__(
        self,
        client: Any,
        rule: Optional[RulePlanner] = None,
        max_repairs: int = 1,
        raw_log_limit: int = 800,
    ) -> None:
        self.client = client
        self.rule = rule or RulePlanner()
        self.max_repairs = max(0, int(max_repairs))
        self.raw_log_limit = raw_log_limit

    @classmethod
    def from_env(
        cls, env: Optional[Mapping[str, str]] = None, rule: Optional[RulePlanner] = None
    ) -> "LLMPlanner":
        return cls(LLMHTTPClient(LLMConfig.from_env(env)), rule=rule)

    def _user_prompt(self, state: Dict[str, Any], options: Dict[str, Any]) -> str:
        allowed_stages = list(options.get("stages") or [])
        allowed_targets = list(options.get("targets") or [])
        brief = json.dumps(state_brief(state), indent=2, ensure_ascii=False)
        example = {
            "action": "run_stage",
            "stage": allowed_stages[0] if allowed_stages else "report",
            "target": None,
            "reason": "One short sentence explaining the choice.",
        }
        return (
            "Choose the next action for this authorized assessment.\n\n"
            f"allowed_stages (pick exactly one): {json.dumps(allowed_stages)}\n"
            f"allowed_targets (use null or exactly one): {json.dumps(allowed_targets)}\n\n"
            f"Current run state:\n{brief}\n\n"
            f"Response JSON schema example:\n{json.dumps(example)}\n\n"
            "Hard rules:\n"
            "- Output ONLY the JSON object: no markdown fences, no prose before or after.\n"
            "- Keys must be exactly action, stage, target, reason.\n"
            "- action must be the literal string 'run_stage'.\n"
            "- stage must be one of allowed_stages.\n"
            "- target must be null or a string from allowed_targets.\n"
            "- reason must be a non-empty string of at most 240 characters."
        )

    def _fallback(
        self,
        state: Dict[str, Any],
        options: Dict[str, Any],
        error: str,
        attempts: List[Dict[str, Any]],
    ) -> Decision:
        try:
            rule_decision = self.rule.decide(state, options)
            stage, target, reason = rule_decision.stage, rule_decision.target, rule_decision.reason
        except Exception as exc:  # pragma: no cover - rule planner should never fail
            raise PlannerError(f"LLM planner failed ({error}) and rule fallback failed: {exc}") from exc
        raw_response = attempts[-1]["raw_response"] if attempts else None
        return Decision(
            source="fallback",
            stage=stage,
            target=target,
            reason=reason,
            raw_response=raw_response,
            error=error,
            attempts=attempts,
        )

    def decide(self, state: Dict[str, Any], options: Dict[str, Any]) -> Decision:
        stages = options.get("stages") or []
        if not stages:
            raise PlannerError("LLM planner has no allowed stage to choose")
        system = _SYSTEM_PROMPT
        base_prompt = self._user_prompt(state, options)
        prompt = base_prompt
        attempts: List[Dict[str, Any]] = []

        for attempt_index in range(self.max_repairs + 1):
            try:
                raw = self.client.complete(system, prompt)
            except LLMError as exc:
                return self._fallback(state, options, f"LLM request failed: {exc}", attempts)
            except Exception as exc:  # network/client bugs must never crash an assessment
                return self._fallback(state, options, f"LLM client error: {exc}", attempts)
            raw_text = raw if isinstance(raw, str) else str(raw)
            action, error = validate_action(raw_text, options)
            if error is None and action is not None:
                return Decision(
                    source="llm" if attempt_index == 0 else "llm_repair",
                    stage=action["stage"],
                    target=action["target"],
                    reason=action["reason"],
                    raw_response=truncate(raw_text, self.raw_log_limit),
                    error=None,
                    attempts=attempts,
                )
            attempts.append(
                {
                    "attempt": attempt_index + 1,
                    "raw_response": truncate(raw_text, 400),
                    "error": error or "unknown validation error",
                }
            )
            if attempt_index < self.max_repairs:
                prompt = (
                    base_prompt
                    + "\n\n---\nYour previous response was rejected by the action-schema validator.\n"
                    + f"Validation error: {error}\n"
                    + f"Previous raw response:\n{raw_text[:1500]}\n"
                    + "Return ONLY one corrected JSON object that satisfies the schema. "
                    + "No markdown fences and no commentary."
                )

        error_summary = "invalid LLM planner output after repair: " + "; ".join(
            f"attempt {item['attempt']}: {item['error']}" for item in attempts
        )
        return self._fallback(state, options, error_summary, attempts)


def make_planner(name: str, env: Optional[Mapping[str, str]] = None) -> Any:
    key = (name or "").strip().lower()
    if key == "rule":
        return RulePlanner()
    if key == "llm":
        return LLMPlanner.from_env(env)
    raise PlannerError(f"unknown planner {name!r}; choose 'rule' or 'llm'")

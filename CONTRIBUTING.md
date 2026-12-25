# Contributing to sentinel-rt

Thanks for helping make evidence-backed security checks boring, reproducible and hard to misuse. This project is small on purpose; the rules below are what keep it trustworthy.

## Ground rules

- **Authorized targets only.** Never include real scan output, hostnames, IPs, credentials or tokens from systems you do not own or have written permission to test. Tests use the built-in loopback lab or local stubs.
- **Core stays standard library only.** Python 3.10+ and no third-party runtime dependencies. `pytest` is optional for development; the shipped suite uses `unittest`.
- **No exploit code.** Plugins are safe, bounded checks (discovery / configuration review). No brute force, payload fuzzing, injection exploitation, credential stuffing or destructive requests.
- **Every finding must be provable.** A plugin that cannot define a fresh re-request/re-probe proof and a confirmation predicate is not ready.
- **Scope enforcement is not optional.** New network operations must go through `Requester`/`Scope`. Do not import `socket`, `ssl`, `http.client` or `urllib` for target traffic from a plugin or stage.
- **The LLM never gets direct network or shell access.** It may only choose the next allowed stage from the strict action schema. Anything it says is untrusted input and must be validated.

See [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) for community expectations.

## Development setup

```bash
git clone <your fork>
cd sentinel-rt
python -m venv .venv
# Windows: .venv\Scripts\activate    POSIX: source .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

Manual smoke test:

```bash
sentinel lab up --port 8088
sentinel run --scope examples/scope.json --creds admin:admin
sentinel verify <runId>
sentinel lab down
```

The optional TLS lab variant is:

```bash
sentinel lab up --port 8088 --tls-port 8443
sentinel run --scope examples/scope-tls.json --out runs-tls
sentinel verify <runId> --out runs-tls
sentinel lab down
```

## Project layout

```text
sentinel/
├── scope.py        scope parsing + allow/exclude engine + endpoint expansion + quick_scope
├── requester.py    scoped HTTP/TCP/TLS/DNS operations, token bucket, audit logging
├── audit.py        thread-safe append-only JSONL audit log
├── planners.py     rule planner, strict-schema LLM planner, LLM HTTP clients
├── runner.py       orchestration loop, run directory allocation, result summary
├── cvss.py         CVSS v3.1 base scoring from vectors
├── findings.py     finding construction helper
├── evidence.py     evidence filename helper, manifest builder, verify_run
├── report.py       JSON/Markdown report rendering
├── labctl.py       detached lab lifecycle (up/status/down)
├── cli.py          argparse CLI (sentinel)
├── data/           plugin wordlists (paths.json)
├── checks/         plugin registry + one module per plugin
└── stages/         recon, fingerprint, checks, prove, report_stage
examples/           scope files, built-in lab server + certs, committed demo run
tests/              unittest suite and shared lab fixture (tests/support.py)
docs/, extras/      reference docs, comparison, templates, provider setup
launch/             launch posts
```

## Invariants to preserve

1. **Authorization gate before side effects.** `Runner.run` and `Runner.dry_run` call `Scope.validate_for_run()` before creating a run directory or socket. `run` must fail with a clear error when `authorized_by` is missing or blank.
2. **Every network call goes through the scoped requester.** That includes recon DNS/reverse DNS, TCP probes, HTTP GET/HEAD/POST, TLS handshakes/protocol probes and evidence re-requests. Denied attempts are logged with a human-readable reason; they never open a socket.
3. **Exclusions always win.** Check excludes before allows and across resolved addresses, including hostname excludes resolved to target IPs.
4. **DNS pinning.** The requester connects only to addresses returned by the scope check while keeping the original hostname for `Host`/SNI. Do not add an extra DNS lookup between authorization and connect.
5. **Redirects re-authorize.** Any redirect following must go through a fresh scope decision and audit entry. Out-of-scope redirects raise `OutOfScopeError` and are logged.
6. **Dry-run is strictly offline.** `--dry-run` must not resolve DNS, open sockets, contact the LLM or write files. Tests patch `socket`/`urlopen` to fail if touched.
7. **Evidence is fresh and bounded.** `prove` re-requests/re-probes through the scoped requester. Credentials are never written to artifacts (`strip_secret_keys`, redacted `body_obj`); HTTP evidence records the request-body SHA-256 and redacted JSON instead.
8. **Manifest covers the whole run.** `manifest.json` hashes every file in the run directory except itself. `verify` flags hash mismatches, size mismatches, missing artifacts, manifest/evidence disagreements and unexpected files. If you add an artifact type, include it in the manifest prediction logic in `stages/report_stage.py` and update tests.
9. **Reports are sanitized and sorted.** Never serialize in-memory-only keys (`secret_body_obj`, `_*`). Sort findings by CVSS score descending, then ID. Recompute CVSS from vectors; do not hand-enter scores.
10. **Safe methods only.** GET/HEAD/POST allowlist. Header names/values are validated; `Host`, `Content-Length`, `Connection`, `Transfer-Encoding`, `Accept-Encoding` and proxy headers cannot be overridden.

## Adding a check plugin

1. Create `sentinel/checks/<id>.py` exposing `PLUGIN = Plugin(id=..., name=..., description=..., run=run, requires_web=..., requires_creds=...)`.
2. Use `ctx.requester.request(...)` / `.tcp_probe(...)` / `.tls_info(...)` for any network access. Never open sockets directly.
3. Build findings with `make_finding(...)`, supplying a CVSS v3.1 base vector, description, rationale, target, remediation, `details` and a `proof` dictionary with:
   - `type`: `"http"`, `"tcp"` or `"tls"`;
   - for HTTP: `method`, `url`, optional headers/body, and `confirm`;
   - for TCP/TLS: host, port and `confirm`.
4. Add a confirmation branch in `sentinel/stages/prove.py` (`confirm_http`, `confirm_tcp` or `confirm_tls`) that evaluates the predicate against the fresh proof response/probe. Include a clear `detail` string.
5. Register the plugin in `sentinel/checks/__init__.py` (registry order defines finding-ID order).
6. Add tests against the in-process lab (`tests/support.py::RunningLab`) or a synthetic `CheckContext`, plus proof-capture and report/manifest coverage in `tests/test_pipeline.py` if it changes artifact shape.
7. Document detection logic, vectors, evidence fields and limitations in [`docs/CHECK_REFERENCE.md`](docs/CHECK_REFERENCE.md) and update the README plugin table.

If your plugin needs a wordlist, keep it in `sentinel/data/` as JSON, include it in `pyproject.toml` package data, and keep indicators specific enough to avoid soft-404 false positives.

## Changing scope, requester or planners

- Scope: add unit tests in `tests/test_scope.py` for both allow and refusal cases. Refusals must carry a reason; exclusions must beat broad allows.
- Requester: add tests in `tests/test_requester.py`. Any new network primitive must be rate-limited, timeout-bounded, scope-checked, audited on both allow and deny, and free of unvalidated redirect/host overrides.
- Planners: `next_stage_options(state)` is the source of truth for allowed next stages. The LLM action schema is strict (`action`, `stage`, `target`, `reason`; no extra keys). Invalid output gets at most one repair attempt, then falls back to `RulePlanner` with the error and attempts recorded. Add tests in `tests/test_planners.py`.
- CVSS: keep `sentinel/cvss.py` faithful to the v3.1 base formula; add known-vector tests.

## Style and review checklist

- Python 3.10+ syntax; standard library only; type hints on public functions; `from __future__ import annotations` where helpful.
- Keep functions small and deterministic. No `print()` in library code; CLI output goes through `cli.py`.
- No new stubs, `TODO` placeholders or silent exception swallowing in user-facing paths. Network errors during scans should become logged events or failed evidence, not tracebacks.
- Run `python -m unittest discover -s tests -v` before opening a PR. If you change the demo output, regenerate `examples/demo-run/` with the real tool and run `sentinel verify examples/demo-run`.
- Keep docs accurate. If a CLI flag, env var, finding ID or artifact changes, update README, `docs/` (the owning reference page) and tests in the same PR.
- PRs should explain **what changed, why, how it was tested, and any scope/safety implications**. Screenshots of local lab runs are welcome; real-target outputs are not.
- Do not edit generated demo evidence by hand. Regenerate via `sentinel run` and copy the whole run directory.

## Security issues

If you find a way to make `sentinel-rt` contact a host outside scope, bypass the authorization gate, write secrets to artifacts, or make `verify` accept a changed run, please report it privately to the maintainers first (use the repository's security advisory channel) rather than opening a public exploit issue. Include a minimal reproduction using loopback or documentation ranges.

## Commit and PR conventions

- Small, focused commits with imperative subjects, e.g. `checks: add cookie flag plugin` or `scope: refuse mixed in/out-of-scope resolutions`.
- One logical change per PR where practical; include tests and doc updates.
- By contributing you agree your contributions are licensed under the MIT License.

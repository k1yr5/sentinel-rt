![sentinel-rt banner](assets/banner.svg)

# sentinel-rt

**Your pentest should come with receipts. Here is one command that proves every finding.**

`sentinel-rt` is a self-hosted, model-agnostic, evidence-backed security assessment orchestrator for people who are tired of scanner output that cannot be checked. Give it a scope file; it runs scoped recon, fingerprints what is listening, runs a small registry of safe checks, **re-requests every finding to capture fresh proof**, and writes a Markdown + JSON report sealed by a SHA-256 manifest.

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#requirements)
[![Core dependencies: 0](https://img.shields.io/badge/core%20dependencies-0%20(stdlib)-success)](#requirements)
[![Tests: 119 passing](https://img.shields.io/badge/tests-119%20passing-brightgreen)](#tests)
[![Evidence: SHA-256 manifest](https://img.shields.io/badge/evidence-SHA--256%20manifest-blueviolet)](#receipts-not-vibes)
[![Planner: rule &#124; llm](https://img.shields.io/badge/planner-rule%20%7C%20llm-informational)](#planners)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

```text
scope.json -> recon -> fingerprint -> checks -> prove -> report.md + report.json + evidence/ + manifest.json
```

- **Zero runtime dependencies.** Python 3.10+ standard library only. No SDKs, no database, no Docker required.
- **Scope is a network-layer gate, not a suggestion.** An authorization gate plus allow/exclude rules are enforced before every DNS lookup, TCP connect, HTTP request and TLS handshake.
- **Every finding has a receipt.** Request line, response headers, body SHA-256, timestamp, reproduction result, and a manifest that `sentinel verify` re-hashes offline.
- **Offline by default.** The rule planner is deterministic and needs no model. An optional LLM planner (OpenAI-compatible, Anthropic or Ollama over plain `urllib`) can pick the next stage from a strict JSON schema and falls back to the rule planner on bad output.
- **60-second local demo.** A deliberately misconfigured loopback lab produces **12 real, reproduced findings with zero internet access**; the actual artifacts are committed under [`examples/demo-run/`](examples/demo-run/).

---

## Why now: the Dec 2026 autonomous pentest wave

Autonomous pentesting is having its moment. **ARTEX** is adding roughly **+8.9k stars/month** and **Decepticon** roughly **+7.7k stars/month** as of December 2026: LLM-driven offensive stacks are moving from research demos into self-hosted agent platforms.

That wave proves demand, but it also exposes the gap `sentinel-rt` fills:

| The wave's promise | The question it leaves open | sentinel-rt's answer |
|---|---|---|
| Agents plan and act on their own | What stops an agent from stepping outside the authorized boundary? | A fail-closed scope engine and authorization gate that the LLM cannot override |
| Findings stream out continuously | Can I hand this to an auditor or client tomorrow? | Fresh re-requested evidence for every finding + a SHA-256 manifest |
| Every team wants self-hosted AI | Do I need a GPU, Postgres and Docker to start? | Python stdlib, one `pip install -e .`, local lab included |
| Models change monthly | Am I locked into one provider? | Deterministic rule planner by default; OpenAI-compatible / Anthropic / Ollama adapter optional |

`sentinel-rt` is deliberately **not** another exploit framework. It is the small, auditable, evidence-first layer you can put in front of an authorized staging or lab target today, and the receipt chain your compliance reviewer can replay tomorrow. For an honest feature-by-feature comparison with ARTEX, Decepticon, nuclei, ZAP baseline and nikto, see [`docs/COMPARISON.md`](docs/COMPARISON.md).

---

## 60-second demo: real findings on localhost, zero internet

Requirements: Python 3.10 or newer and a shell. Nothing else.

```bash
git clone https://github.com/k1yr5/sentinel-rt.git
cd sentinel-rt
python -m pip install -e .                           # console script: sentinel
# (python -m sentinel works identically without installing)

sentinel lab up                                      # deliberately vulnerable loopback lab on 127.0.0.1:8088
sentinel run --scope examples/scope.json --creds admin:admin
sentinel verify <runId>                              # prints: OK: 18 artifacts verified ...
sentinel show <runId>                                # summary + finding list
sentinel lab down
```

The `run` above was executed for real; here is its actual output:

```text
Lab started (pid 23592): http://127.0.0.1:8088
Run 20261225-042132-9d370b complete in 0.85s (planner: rule)
Scope: examples/scope.json | Authorized by: Sentinel-rt demo operator (local lab only)
Findings: 12 | Critical 1, High 1, Medium 7, Low 3, None 0
Evidence: 12/12 reproduced | Requests: 39 (0 refused by scope)

  [CRITICAL]  9.8  F-012  Default credentials accepted for user 'admin'
  [HIGH    ]  7.5  F-006  Exposed Git repository configuration
  [MEDIUM  ]  6.5  F-007  Administrative interface publicly reachable
  [MEDIUM  ]  6.1  F-001  Missing Content-Security-Policy header
  [MEDIUM  ]  6.1  F-011  CORS wildcard origin allowed together with credentials
  [MEDIUM  ]  5.3  F-008  Web server status page exposed
  [MEDIUM  ]  5.3  F-009  Directory listing enabled at /uploads/
  [MEDIUM  ]  5.3  F-010  Server header discloses version SentinelLab/0.9.4
  [MEDIUM  ]  4.3  F-002  Missing X-Frame-Options header
  [LOW     ]  3.1  F-003  Missing X-Content-Type-Options header
  [LOW     ]  3.1  F-004  Missing Referrer-Policy header
  [LOW     ]  3.1  F-005  Missing Permissions-Policy header

Report:   runs\20261225-042132-9d370b\report.md
JSON:     runs\20261225-042132-9d370b\report.json
Manifest: runs\20261225-042132-9d370b\manifest.json
Verify:   sentinel verify 20261225-042132-9d370b --out runs
```

Then check the receipts yourself:

```text
$ sentinel verify 20261225-042132-9d370b --out runs
OK: 18 artifacts verified against runs\20261225-042132-9d370b\manifest.json (run 20261225-042132-9d370b).
```

The exact artifacts from this run — report, JSON, all 12 evidence files, audit log and manifest — are committed in [`examples/demo-run/`](examples/demo-run/). Because the manifest uses relative paths, you can verify the checked-in copy directly:

```bash
sentinel verify examples/demo-run
sentinel show examples/demo-run
```

Prefer not to pass demo credentials? Run without `--creds admin:admin`: the default-credentials plugin is skipped (and logged as skipped), and the lab still produces **11 evidence-backed findings**.

### Report excerpt (real, from `examples/demo-run/report.md`)

```markdown
## Executive summary

| Severity | Findings |
|---|---:|
| Critical | 1 |
| High | 1 |
| Medium | 7 |
| Low | 3 |
| None | 0 |
| **Total** | **12** |

- **Risk rating:** Critical (highest CVSS base score: 9.8)
- **Evidence:** 12/12 findings reproduced on a fresh request
- **Audit:** 39 network events recorded, 0 refused by the scope engine

### Critical (1)

#### F-012 · 9.8 Critical · Default credentials accepted for user 'admin'

- **Plugin:** `default-credentials`
- **Target:** `http://127.0.0.1:8088/api/login`
- **CVSS v3.1:** `9.8` (Critical) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Proof request:** `POST http://127.0.0.1:8088/api/login`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-012.json`](evidence/F-012.json) — SHA-256 `02d5baba8a963bd55affeac001366a8f4ba7faa79c199fce6eae9ee93402f7f4`
- **Remediation:** Force a password change on first login, remove default accounts, enforce strong password policy and rate limiting, and enable MFA for privileged users.
```

Open the committed report for the complete evidence tables, planner decisions, stage timings, scope metadata and full request audit log: [`examples/demo-run/report.md`](examples/demo-run/report.md).

### Optional TLS variant

The lab can also start an HTTPS listener with a bundled near-expiry self-signed certificate:

```bash
sentinel lab up --port 8088 --tls-port 8443
sentinel run --scope examples/scope-tls.json --out runs
```

That run produces **13 reproduced findings**, including HSTS missing and `TLS certificate expires within 30 days`, with protocol-level TLS evidence at `evidence/F-013.json`.

---

## Receipts, not vibes

Most scanners stop after "I saw something." `sentinel-rt` adds a dedicated `prove` stage:

1. `checks` records a finding **and its proof recipe** (HTTP method, URL, headers/body, or a TCP/TLS probe).
2. `prove` re-issues that request through the same scoped, rate-limited `Requester` and writes `runs/<runId>/evidence/<findingId>.json` containing:
   - `request_line` and the exact request headers (passwords redacted in artifacts),
   - `response_status` and every response header,
   - `body_sha256`, byte count and a short preview,
   - `timestamp` and `captured_at`,
   - `reproduced` plus a human-readable `verification` result.
3. `report` re-verifies that all evidence exists, then hashes every artifact in the run directory into `manifest.json` (SHA-256 + byte size per file).
4. `sentinel verify <runId>` recomputes every hash and flags **modified, missing or unexpected** files. Exit code is `0` only when the run is intact.

HTTP findings use a fresh GET/HEAD/POST as proof. Network-level findings use an honest protocol-level receipt: a fresh TCP connect with banner hash for dangerous open ports, and a fresh TLS handshake with certificate/protocol metadata hash for TLS findings. Default-credential findings never write the supplied password to disk; evidence records `"password": "<redacted>"` and the request-body SHA-256.

Verify the checked-in demo manifest:

```bash
$ sentinel verify examples/demo-run
OK: 18 artifacts verified against examples\demo-run\manifest.json (run 20261225-042132-9d370b).
```

Try tampering with a copy and `verify` will refuse it:

```text
FAILED: 2 manifest issue(s) for ...
  - hash mismatch: evidence/F-006.json
  - size mismatch: evidence/F-006.json (manifest 2298, actual 2299)
```

---

## What it checks

`sentinel checks` prints the live registry. The eight plugins in v0.1.0:

| Plugin ID | What it finds | Requires | Notes |
|---|---|---|---|
| `missing-headers` | Missing CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and HSTS on HTTPS | Web endpoint | One finding per missing header; X-Frame-Options is suppressed when CSP already sets `frame-ancestors` |
| `exposed-paths` | Exposed `.git/config`, `.env`, `/admin`, `/server-status`, Actuator, debug, phpinfo, API docs and more | Web endpoint | 13-entry JSON wordlist; compares each hit against a random miss baseline (status + length + body hash) to reject soft-404s |
| `directory-listing` | Browsable directory indexes on common upload/backup/static paths | Web endpoint | Detects "Index of …", "Parent Directory" and similar markers |
| `banner-version-leak` | `Server` / `X-Powered-By` headers that disclose version numbers | Web endpoint | Flags versions such as `SentinelLab/0.9.4` |
| `cors-wildcard-credentials` | `Access-Control-Allow-Origin: *` together with `Access-Control-Allow-Credentials: true` | Web endpoint | Sends an `Origin` probe and records the response headers |
| `tls-posture` | Accepted TLS 1.0/1.1, expired certificates, certificates expiring within 30 days | HTTPS endpoint | Handshake probes per protocol version plus certificate subject, issuer, validity and SHA-256 |
| `default-credentials` | Default credential pair accepted by a login API | Web + `--creds` | **Opt-in only.** Sends one invalid-login baseline, then each supplied `USER:PASS` via JSON POST |
| `exposed-dangerous-ports` | Open ports mapped to risky services: 21, 23, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017 | Recon open ports | Findings include service-specific rationale; reachability only, no exploitation |

Every finding carries a CVSS v3.1 base vector; the numeric score and severity bucket are **computed from the vector** by an in-tree implementation of the CVSS v3.1 formula (including the official Roundup function and Scope-Changed rules). Findings are sorted by score descending, then ID.

For every plugin's indicators, vectors, evidence shape and limitations, see [`docs/CHECK_REFERENCE.md`](docs/CHECK_REFERENCE.md).

### Safe testing posture

- No exploitation, payload fuzzing, password brute force, injection tests or file uploads.
- Default-credential probing happens **only** when you pass `--creds` explicitly.
- HTTP methods are allowlisted to `GET`, `HEAD` and `POST`; anything else is refused and logged.
- Responses are capped by `max_bytes`; timeouts, rate limits and redirect handling are centralized.
- The lab binds `127.0.0.1` only.

---

## CLI

Install once with `python -m pip install -e .`; every command is also available as `python -m sentinel ...`.

| Command | What it does |
|---|---|
| `sentinel run --scope scope.json [--planner rule\|llm] [--out runs/] [--dry-run] [--json] [--creds USER:PASS] [--creds-endpoint /api/login]` | Validate authorization, run the scoped pipeline, write report + evidence + manifest. `--dry-run` performs **no sockets, no DNS and no file writes**. |
| `sentinel scan <target> --ports 8088,8443 [--out runs/] [--json] [--creds ...]` | Quick single-target scan. Builds an in-memory scope from the explicit target and still goes through every scope/requester guard. |
| `sentinel checks [--json]` | List registered check plugins and their requirements. |
| `sentinel show <runId> [--out runs/] [--json]` | Print a run's summary and findings; accepts a run ID under `--out` or a run directory path. |
| `sentinel verify <runId> [--out runs/] [--json]` | Re-hash every artifact against `manifest.json`; exit `0` if intact, `1` if tampered/missing/extra. |
| `sentinel lab up [--port 8088] [--tls-port 8443]` | Start the deliberately vulnerable loopback lab in the background (`--tls-port 0` disables TLS, the default). |
| `sentinel lab status` | Show whether the lab is running (exit `0` running, `1` not running). |
| `sentinel lab down` | Stop the lab and clean up state (idempotent). |
| `sentinel --version` | Print the version. |

Common options:

| Option | Meaning |
|---|---|
| `--scope PATH` | JSON scope file, or flat YAML-lite (`targets` list, etc.) |
| `--planner rule\|llm` | Offline deterministic planner (default) or optional LLM planner |
| `--out DIR` | Where run directories are created (default `runs/`) |
| `--dry-run` | Rule 1. Validate authorization and scope, expand endpoints, print the plan; **zero network I/O and zero files written** |
| `--json` | Machine-readable output on stdout for `run`, `scan`, `checks`, `show`, `verify` |
| `--creds USER:PASS` | Enable the opt-in default-credential API probe; repeatable |
| `--creds-endpoint PATH` | Login API path on each discovered web origin (default `/api/login`) |

Examples:

```bash
# Validate a scope and inspect the planned stages without touching the network
sentinel run --scope examples/scope.json --dry-run

# Quick single-target scan (still scope-enforced), JSON summary
sentinel scan http://127.0.0.1:8088 --out runs --json

# List checks
sentinel checks

# Inspect a finished run
sentinel show 20261225-042132-9d370b --out runs
sentinel verify 20261225-042132-9d370b --out runs

# LLM planner with a local Ollama model; falls back to rule plan on invalid output
SENTINEL_LLM_PROVIDER=ollama SENTINEL_LLM_MODEL=qwen2.5:7b \
  sentinel run --scope examples/scope.json --planner llm
```

Exit codes: `0` success, `1` verification failure or unexpected runtime error, `2` usage/scope/authorization/planner-configuration error.

---

## Scope & authorization

> **Feature, not fine print:** scope enforcement lives below the planner. The rule planner, an LLM planner, a check plugin or a malicious redirect cannot talk the requester into leaving scope.

### `scope.json` example

```json
{
  "targets": [
    "http://127.0.0.1:8088",
    "staging.example.internal",
    "10.20.0.0/30"
  ],
  "exclude": [
    "10.20.0.2",
    "staging.example.internal:8443"
  ],
  "ports": [80, 443, 8080, 8443],
  "rate_limit": 5,
  "max_threads": 4,
  "timeout": 5,
  "max_bytes": 131072,
  "max_hosts": 256,
  "authorized_by": "Jane Doe, CISO — Engagement #2026-042",
  "engagement": "Q4 2026 pre-deploy staging assessment"
}
```

| Field | Required | Meaning |
|---|---|---|
| `targets` | yes | Non-empty list of hostnames, `host:port`, IPv4/IPv6 literals, CIDRs, or `http(s)://` URLs. A URL allow rule pins its host and port; its scheme and path are fingerprinting hints. |
| `exclude` | no | Same syntax. **Exclusions always win**, even over a hostname or CIDR allow rule. Hostname exclusions also match targets resolving to the same IP. |
| `ports` | no | TCP ports for host/CIDR targets (default `[80, 443]`); URL and `host:port` entries carry their own port. |
| `rate_limit` | no | Requests/operations per second, enforced by a shared thread-safe token bucket (`capacity = max(1, rate)`, default 5). Applies to DNS, TCP, HTTP, TLS and reverse DNS. |
| `max_threads` | no | 1–64 (default 4). Caps concurrent per-endpoint recon when multiple endpoints exist; later stages run sequentially. |
| `timeout` | no | Per-connection timeout in seconds (default 5). |
| `max_bytes` | no | Maximum response bytes captured per HTTP response (default 131072). Truncation is recorded and hashes cover captured bytes. |
| `max_hosts` | no | CIDR expansion cap (default 256), enforced before any packet is sent. |
| `authorized_by` | **yes for `run`** | Non-empty name of the authorizing person/engagement. Missing/blank fails the gate with exit code `2` before any run directory or socket exists. |
| `engagement` | recommended | Free-form engagement label shown in the report. |

JSON is canonical. A minimal flat YAML subset is also accepted (top-level keys, scalar values, block or inline lists), e.g. `sentinel run --scope scope.yaml`. See [`docs/SCOPE_FILE.md`](docs/SCOPE_FILE.md) for the complete annotated reference.

### How enforcement works

- **Authorization gate.** `run` requires `authorized_by` to be a non-empty string. There is no `--force`, no implicit bypass, and even `--dry-run` refuses an unauthorized scope. `scan` fills `authorized_by` with an explicit "CLI operator supplied target" note and applies the same engine.
- **Resolve, then decide.** For every host/port, `Scope.check_host` resolves DNS, then requires **every** resolved address to be covered by an allow rule for that port. A hostname that resolves partly in and partly out of scope is refused.
- **Loopback is explicit.** `127.0.0.1`, `::1` and `localhost` are never allowed implicitly; they must appear in `targets` (directly, via CIDR, or via URL). The local demo scope lists `http://127.0.0.1:8088` explicitly.
- **Exclusions always win.** Excludes are checked first, across hostname, hostname-resolved IPs, IP literals, CIDRs and ports. If anything matches, the operation is refused and the reason names the rule.
- **DNS pinning.** The requester connects to an already-authorized IP address while keeping the original hostname for the `Host` header and TLS SNI, so a second DNS lookup cannot rebind the connection. IPv4 is preferred for dual-stack names and the remaining authorized addresses are tried as fallback.
- **Redirects are re-checked.** Following a redirect performs a fresh scope decision for the new origin. A redirect to an excluded or unlisted port/host is refused and logged; the `Location` target is never contacted.
- **One choke point.** Recon, fingerprint, checks and prove share one `Requester`. There is no direct socket call in a plugin or stage. Refusals (bad scheme, URL credentials, disallowed method, forbidden `Host` override, out-of-scope host/port) are written to the audit log with a reason.
- **Bounded and polite.** Token-bucket rate limit, connection timeouts, `max_bytes` response caps, GET/HEAD/POST allowlist, redirect depth limit, CIDR host cap and explicit exclusions.
- **Dry-run is truly offline.** `--dry-run` parses and validates scope, expands endpoints and prints the planned stages/branches. It opens no sockets, performs no DNS lookup, makes no LLM call and writes no files.
- **Refusals are visible.** Denied events appear in `audit.json`, `report.json`, `audit.jsonl`, the Markdown audit log, and the report's "Scope enforcement & refused actions" section with their logged reason.

Quick scan builds an in-memory scope from your explicit target and still runs through the same `Scope` and `Requester`; a URL target pins its host and port, while `--ports` creates host-level port rules for that scan.

---

## Planners

### `rule` — offline default

Deterministic and adaptive, with no model or network beyond the scoped targets:

1. After `recon`: **zero open ports** → adaptive branch skips fingerprint/checks/prove and writes the report directly.
2. Otherwise → `fingerprint` → `checks`.
3. After `checks`: **zero findings** → adaptive branch skips prove and writes the report.
4. Otherwise → `prove` → `report`.

Every decision is logged with step, source, stage, optional focus target, reason and any fallback error. The log appears in `run.json`, `report.json` and the report's "Planner decisions" table.

### `llm` — optional, strict-schema, with repair and fallback

The LLM planner is a **planner only**: it never touches the target network and cannot widen scope. At each step the orchestrator offers the allowed next stage(s) and allowed focus targets, and the model must reply with exactly:

```json
{
  "action": "run_stage",
  "stage": "prove",
  "target": "http://127.0.0.1:8088/",
  "reason": "Twelve findings exist and need fresh evidence before reporting."
}
```

Validation is strict: only the four keys above, `action` must be `run_stage`, `stage` must be in the currently allowed set, `target` must be `null` or one of the advertised targets, and `reason` must be 1–240 characters. No markdown fences, no prose. On invalid output the planner makes **one repair attempt** that includes the validation error and the previous raw reply; if the repaired reply is still invalid, or the transport fails, it **falls back to the rule planner** for that step and records `source: "fallback"` with the raw reply and error in the decision log.

Supported providers (plain `urllib.request`, no SDK):

| Provider | Env vars | Default model | Endpoint |
|---|---|---|---|
| OpenAI-compatible | `SENTINEL_LLM_PROVIDER=openai`, `SENTINEL_LLM_BASE_URL`, `SENTINEL_LLM_API_KEY` (or `OPENAI_API_KEY`), `SENTINEL_LLM_MODEL` | `gpt-4o-mini` | `POST {base}/chat/completions` with `response_format: json_object` |
| Anthropic | `SENTINEL_LLM_PROVIDER=anthropic`, `SENTINEL_LLM_BASE_URL`, `SENTINEL_LLM_API_KEY` (or `ANTHROPIC_API_KEY`), `SENTINEL_LLM_MODEL` | `claude-3-5-sonnet-20241022` | `POST {base}/v1/messages` |
| Ollama | `SENTINEL_LLM_PROVIDER=ollama`, `SENTINEL_LLM_BASE_URL`, `SENTINEL_LLM_MODEL` | `qwen2.5:7b` | `POST {base}/api/chat` with `format: json` |

`SENTINEL_LLM_TIMEOUT` sets the model request timeout (default 30s). Cloud defaults require an API key; custom `SENTINEL_LLM_BASE_URL` endpoints may run keyless (for example LM Studio, vLLM or a local gateway). Provider setup for all three is documented in [`extras/provider-setup.md`](extras/provider-setup.md).

---

## Architecture

```mermaid
flowchart LR
    SF[scope.json] --> SG[Authorization gate + Scope engine]
    SG --> PL{Planner}
    PL -->|rule: deterministic adaptive| ORCH[Orchestrator]
    PL -->|llm: strict JSON schema, repair, fallback| ORCH
    ORCH --> R[1 recon]
    ORCH --> F[2 fingerprint]
    ORCH --> C[3 checks]
    ORCH --> P[4 prove]
    ORCH --> W[5 report]

    R --> RQ[Scoped Requester]
    F --> RQ
    C --> RQ
    P --> RQ
    SG -. allow / exclude decision for every host+IP+port .-> RQ
    RQ --> RL[Token bucket + timeout + GET/HEAD/POST + max bytes + DNS pinning]
    RL --> T[(Authorized targets)]
    RQ --> AUD[(audit.jsonl: every allowed + refused event)]

    C --> REG[Plugin registry: 8 checks]
    P --> EV[evidence/F-###.json: request line + headers + body SHA-256 + timestamp]
    W --> MD[report.md]
    W --> JS[report.json + findings.json + run.json + audit.json]
    W --> MF[manifest.json: SHA-256 of every artifact]
    EV --> MF
    PL --> LOG[planner decision log]
    LOG --> JS
    LOG --> MD
```

**Stages in one line each**

| Stage | Responsibility |
|---|---|
| `recon` | Expand scope endpoints, resolve DNS in scope, reverse lookup, TCP connect scan on configured ports with optional banners; captures refusals with reasons. |
| `fingerprint` | HTTP GET headers/title/technology and TLS certificate subject/issuer/validity/protocol versions for each responsive HTTP(S) service. |
| `checks` | Run the plugin registry in deterministic order: header checks, path wordlist with soft-404 baseline, directory listing, banner version leak, CORS, TLS posture, optional default creds, dangerous open ports. Assigns `F-001...` IDs. |
| `prove` | Re-request/re-probe each finding through the scoped requester, evaluate the confirmation predicate, write and hash `evidence/<id>.json`. |
| `report` | Sort by computed CVSS score, render Markdown + JSON with severity buckets, remediation, scope metadata, planner decisions, refused actions and full audit log; write exports and hash the run into `manifest.json`. |

For the full design rationale and data model, see [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md).

---

## Run artifacts & report

```text
runs/<runId>/
├── report.md          # human report: summary, scope, findings by severity, planner log, stage summary, refused actions, audit, evidence table
├── report.json        # machine report: summary, scope, stages, planner decisions, sorted findings, full audit_log
├── findings.json      # sorted, sanitized findings only
├── audit.json         # {schema, run_id, event_count, entries[]}
├── audit.jsonl        # append-only live log; one event per line
├── run.json           # run metadata, planner, checks executed/skipped, stage timings, finding IDs
├── manifest.json      # schema, algorithm, run_id, evidence[] + artifacts[] with SHA-256 and bytes
└── evidence/
    └── F-001.json ... # one fresh proof per finding
```

Example evidence file (`examples/demo-run/evidence/F-006.json`, abbreviated):

```json
{
  "schema": "sentinel-rt/evidence/v1",
  "finding_id": "F-006",
  "proof_type": "http",
  "request_line": "GET /.git/config HTTP/1.1",
  "request_headers": {
    "Host": "127.0.0.1:8088",
    "User-Agent": "sentinel-rt/0.1.0",
    "Accept": "*/*",
    "Accept-Encoding": "identity",
    "Connection": "close"
  },
  "response_status": 200,
  "response_reason": "OK",
  "response_headers": [
    {"name": "Server", "value": "SentinelLab/0.9.4"},
    {"name": "Content-Type", "value": "text/plain; charset=utf-8"}
  ],
  "body_sha256": "6862325af1ec665fb871e379c77bee11e1173f2bae0ad7e3b84a031509518c6e",
  "body_bytes": 266,
  "body_preview": "[core] repositoryformatversion = 0 ...",
  "timestamp": "2026-12-25T04:21:33.0...",
  "reproduced": true,
  "verification": {"kind": "path_accessible", "passed": true, "detail": "HTTP 200; indicator '[core]' present in 266 bytes."}
}
```

Manifest shape:

```json
{
  "schema": "sentinel-rt/manifest/v1",
  "run_id": "20261225-042132-9d370b",
  "algorithm": "sha256",
  "hash_scope": "all files in the run directory except manifest.json",
  "findings_count": 12,
  "evidence": [
    {"id": "F-012", "path": "evidence/F-012.json", "sha256": "...", "reproduced": true, "plugin": "default-credentials", "title": "..."}
  ],
  "artifacts": [
    {"path": "audit.json", "sha256": "...", "bytes": 19894},
    {"path": "evidence/F-012.json", "sha256": "...", "bytes": 2404}
  ]
}
```

`sentinel verify` recomputes each artifact's SHA-256 and byte size, requires all evidence entries to agree with hashed artifacts, and rejects any unlisted file in the run directory. It is offline integrity verification, not a signature: anyone who can rewrite both the files and the manifest can forge a run. A signed-manifest option is on the roadmap.

See [`examples/demo-run/report.md`](examples/demo-run/report.md) and [`examples/demo-run/report.json`](examples/demo-run/report.json) for complete real outputs.

---

## Built-in lab (`examples/lab/`)

A single-file Python stdlib server (`examples/lab/server.py`) intentionally misconfigured for demos:

- Missing security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy; HSTS on TLS)
- `/.git/config` → 200
- `/admin` → 200 admin console
- `/server-status` → 200 status page
- `/uploads/` → 200 directory listing
- CORS `Access-Control-Allow-Origin: *` with `Access-Control-Allow-Credentials: true`
- `Server: SentinelLab/0.9.4` version banner
- `POST /api/login` accepting `admin` / `admin` (exercised only with `--creds admin:admin`)
- Optional HTTPS variant with a bundled self-signed near-expiry certificate (`--tls-port 8443`)

```bash
sentinel lab up --port 8088
sentinel lab status
sentinel lab down
```

Lab state and logs live in the system temp directory (`sentinel-rt-lab/` by default, override with `SENTINEL_LAB_STATE`). The server always binds `127.0.0.1`. The bundled TLS key is a public demo key and must never be reused. See [`examples/lab/certs/README.md`](examples/lab/certs/README.md).

---

## Requirements, install & tests

**Requirements:** Python 3.10+ on Linux, macOS or Windows. Core runtime has zero third-party dependencies. Optional `pytest` is only a convenience for running the suite.

```bash
python -m pip install -e .
sentinel --version
# or without installing:
python -m sentinel --version
```

### Tests

```bash
python -m unittest discover -s tests -v
# optional, if you prefer pytest:
pytest -q
```

The 119-test suite covers:

- scope enforcement: out-of-scope refusal, loopback not implicit, excludes always winning (host/port/IP/CIDR/hostname), URL port restrictions, CIDR expansion caps, DNS failure, mixed in/out-of-scope resolution, authorization gate;
- adversarial QA regressions: non-finite `rate_limit`/`timeout`/LLM timeout rejection before run dir or socket, invisible-only `authorized_by`, invalid UTF-8 and deeply nested scope files wrapped as `ScopeError`, malformed URL paths rejected at scope load, wordlist and `--creds-endpoint` containment, concurrent `lab up` locking, wildcard/loopback port detection, malformed lab state cleanup and orphan listener reaping;
- requester policy: token bucket burst/refill/thread safety, rate limiter applied by requester, method allowlist, header guards, `max_bytes` truncation, connection errors, redirects refused when out of scope, refusal logging with no socket opened;
- every check plugin against the real in-process lab HTTP and HTTPS servers, plus synthetic cases for dangerous ports, weak TLS protocols and expired certificates;
- CVSS v3.1 known-vector scores, Scope-Changed math, Roundup, severity boundaries, invalid vectors;
- planner ordering and adaptive branches, strict action schema validation, LLM repair, invalid-twice fallback, transport-error fallback, and OpenAI-compatible / Anthropic / Ollama request+response handling against a local stub;
- evidence hashing and `verify` detection of tampered, missing and extra files;
- JSON/Markdown report contents, sorting, severity buckets, audit log, password redaction;
- CLI dry-run with sockets/DNS/LLM network calls patched to fail, authorization gate exit codes, `checks`, `run`/`show`/`verify` roundtrip, `scan`, and the full `lab up → scan → verify → lab down` lifecycle.

CI runs the suite on Python 3.10, 3.11 and 3.12 and performs a live lab smoke run; see [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Limitations & honest scope

`sentinel-rt` is a **safe first-pass posture scanner with an evidence chain**, not a full penetration testing platform and not a proof of security.

- It does not test injection, XSS, SSRF, request smuggling, access control/IDOR, deserialization, file uploads, business logic, client-side issues, CSP quality, cookie flags, TLS cipher strength/chain trust, or UDP services.
- Open-port findings prove reachability, not that a service is unauthenticated or vulnerable.
- Header and banner findings are heuristic; a missing header is not automatically exploitable. CVSS vectors are chosen per finding type and explained in [`docs/CHECK_REFERENCE.md`](docs/CHECK_REFERENCE.md).
- `verify` proves integrity relative to `manifest.json`, not authenticity against a malicious author who rewrites everything.
- Only use it on systems you are authorized to test. The scope file is an engineering control; it does not replace written authorization or a contract.

---

## Documentation map

| Document | What is inside |
|---|---|
| [`docs/SCOPE_FILE.md`](docs/SCOPE_FILE.md) | Annotated scope schema, rule matching, refused-reason examples, quick-scan semantics |
| [`docs/CHECK_REFERENCE.md`](docs/CHECK_REFERENCE.md) | Every plugin: detection logic, CVSS vectors, evidence fields, false-positive guards, limitations |
| [`docs/METHODOLOGY.md`](docs/METHODOLOGY.md) | Pipeline, planners, proof rules, manifest chain, CVSS scoring, safety/rate limits |
| [`docs/COMPARISON.md`](docs/COMPARISON.md) | Honest comparison with ARTEX, Decepticon, nuclei, ZAP baseline and nikto |
| [`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md) | 45-second recording script for the local demo |
| [`docs/SHOWCASE.md`](docs/SHOWCASE.md) | Demo outputs, walkthrough and screenshots-to-be |
| [`docs/FAQ.md`](docs/FAQ.md) | Authorization, LLM, findings count, `reproduced: false`, `max_threads`, trust |
| [`docs/PITCH.md`](docs/PITCH.md) | Taglines, short blurbs and boilerplate |
| [`extras/provider-setup.md`](extras/provider-setup.md) | OpenAI-compatible, Anthropic and Ollama configuration for `--planner llm` |
| [`extras/README.md`](extras/README.md) | Templates and wordlists index |
| [`launch/LAUNCH.md`](launch/LAUNCH.md) | Show HN, X thread, Reddit posts and title hooks |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Dev setup, invariants, plugin guide, PR checklist |
| [`SECURITY.md`](SECURITY.md) | Vulnerability reporting, threat model, lab binding, and scope-enforcement assumptions |
| [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) | Community expectations |

---

## Roadmap

- [ ] Signed manifests (detached signature / key pinning) so `verify` can distinguish tampering by a third party from an authorized re-seal
- [ ] SARIF and HTML report exporters alongside Markdown + JSON
- [ ] More safe plugins: cookie flags, TLS cipher/chain hygiene, HTTP methods, cache-policy leaks, security.txt presence
- [ ] Custom wordlists and plugin configuration in the scope file
- [ ] Per-stage concurrency beyond recon, with deterministic report ordering
- [ ] Scoped HTTP proxy support for internal networks
- [ ] Optional evidence attachments (redacted response snapshots) with size controls
- [ ] Docker image and a GitHub Action for pre-deploy posture gates (`sentinel verify` an existing run offline)
- [ ] Full YAML 1.2 scope parsing (stdlib subset today)
- [ ] Plugin SDK example and community plugin index

Have a check idea that stays safe, scoped and provable? Open an issue with the "Check proposal" template.

---

## Related

- [**binlens-mcp**](https://github.com/k1yr5/binlens-mcp) — sibling project in the same Dec 2026 starforge crew; pairs static artifact inspection with runtime receipts.
- [**keel-skills**](https://github.com/k1yr5/keel-skills) — sibling project in the same Dec 2026 starforge crew; reusable agent skills for self-hosted workflows.

---

## Star CTA

If `sentinel-rt` saved you from trusting an unverifiable scanner screenshot, **star the repo** and send it to the person who still pastes pentest results without receipts. Issues, plugin proposals and honest comparisons are welcome.

```text
Your pentest should come with receipts. ⭐
```

MIT licensed. See [`LICENSE`](LICENSE).

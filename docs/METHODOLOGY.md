# Methodology

This document explains how `sentinel-rt` plans an assessment, executes it, proves what it reports, scores it, and lets someone else check the math. It describes the behavior of the code in `sentinel/` at version 0.1.0; when this document and the code disagree, the code and its tests win, and a docs issue is welcome.

**What sentinel-rt is, precisely:** a scope-enforced, evidence-backed, non-destructive web and network posture scanner with an explicit planning loop. It is not an exploit framework, a fuzzer or a password cracker. The "autonomous" part is the loop that chooses the next stage from the current run state; the "agent with receipts" part is that every finding must survive a fresh re-check and ends up covered by a SHA-256 manifest.

---

## 1. The pipeline at a glance

```
scope.json ──► validate_for_run()  (authorized_by required)
                   │
                   ▼
        ┌── planner loop ──────────────────────────────────────────┐
        │  options = next allowed stages + allowed focus targets   │
        │  decision = RulePlanner.decide()  or  LLMPlanner.decide()│
        │  decision is logged in planner_decisions                 │
        └───────────────┬──────────────────────────────────────────┘
                        ▼
   recon ──► fingerprint ──► checks ──► prove ──► report
     │            (skip if no open ports)   │
     └──────────────► report ◄───────────────┘ (skip prove if no findings)
                        │
                        ▼
      runs/<run-id>/  report.md, report.json, findings.json,
                      audit.jsonl, audit.json, run.json,
                      evidence/F-###.json, manifest.json
```

| Stage | Function | What it produces in run state |
|---|---|---|
| `recon` | `sentinel/stages/recon.py` | DNS answers, reverse DNS, TCP connect results and banners per endpoint, open/closed ports, refusals, summary counts. |
| `fingerprint` | `sentinel/stages/fingerprint.py` | HTTP(S) endpoint records: probe URL, status, title, headers, technology hints, body hash/size, resolved IP, TLS metadata when HTTPS. |
| `checks` | `sentinel/stages/checks.py` | Runs the plugin registry, assigns finding IDs `F-001`, `F-002`, … in registry order, records executed and skipped plugins. |
| `prove` | `sentinel/stages/prove.py` | One fresh proof per finding, `evidence/F-###.json`, `evidence` block on each finding (`reproduced`, `sha256`, `bytes`). |
| `report` | `sentinel/stages/report_stage.py` | `audit.json`, `findings.json`, `report.json`, `report.md`, `run.json`, then `manifest.json` hashing everything else. |

`report_stage.run()` is always called by the runner after the planner loop ends, so `report` is reached even though it is handled outside `STAGE_FUNCS`.

### Adaptive branches

The planner is not given a free choice of all five stages. `next_stage_options(state)` computes what is legitimately possible next:

| Situation | Allowed next stages | Effect |
|---|---|---|
| `recon` not done | `["recon"]` | Always starts with discovery. |
| After `recon`, zero open ports | `["report"]` (or none if already reported) | Fingerprint, checks and prove are skipped; the report still carries recon, audit and refusals. |
| Open ports found, `fingerprint` not done | `["fingerprint"]` | |
| Fingerprinted, `checks` not done | `["checks"]` | |
| Findings exist, `prove` not done | `["prove"]` | |
| `prove` done, or checks produced zero findings | `["report"]` | |
| `report` done | `[]` | Loop ends. |

There is exactly one valid next stage at every decision point. "Autonomy" here is the loop reacting to the previous stage's output (ports open or not, findings or not), not an open-ended action space. The runner also rejects a planner decision whose stage is not in the allowed list, as a second guard.

---

## 2. Planning: rule planner vs LLM planner

### 2.1 Rule planner (default)

`RulePlanner` (`sentinel/planners.py`) is deterministic, offline and needs no API key. It picks `stages[0]` from the option list and writes a reason built from actual counts, for example:

- `recon`: "Start with scoped DNS resolution and TCP connect discovery to establish the attack surface."
- `fingerprint`: "2 open port(s) found; fingerprint HTTP headers, titles, technology and TLS before running checks."
- `prove`: "9 finding(s) produced; re-request each finding and capture fresh evidence before reporting."
- `report`: "Checks produced no findings; adaptive branch skips prove and writes the report."

Every reason ends up in the report's **Planner decisions** table. There is no randomness and no network access in this planner. With `--planner rule`, a run is reproducible from the scope file and the target's state.

### 2.2 LLM planner (optional, `--planner llm`)

The LLM planner uses the same option list and the same stage functions. It does **not** run tools, write payloads, pick URLs to attack or send network traffic to the target. Its entire output space is:

- `action`: literal `"run_stage"`,
- `stage`: one of the allowed stages for this step,
- `target`: `null` or one of the allowed focus targets (scope targets, discovered open `host:port` pairs, fingerprinted URLs and origins),
- `reason`: one short sentence, at most 240 characters.

Configuration (environment variables):

| Variable | Values / default |
|---|---|
| `SENTINEL_LLM_PROVIDER` | `openai` (default), `anthropic`, `ollama` |
| `SENTINEL_LLM_MODEL` | default `gpt-4o-mini` (openai), `claude-3-5-sonnet-20241022` (anthropic), `qwen2.5:7b` (ollama) |
| `SENTINEL_LLM_BASE_URL` | default `https://api.openai.com/v1`, `https://api.anthropic.com`, `http://127.0.0.1:11434`; any compatible gateway works |
| `SENTINEL_LLM_API_KEY` | falls back to `OPENAI_API_KEY`, `ANTHROPIC_API_KEY` or `OLLAMA_API_KEY` depending on provider; not needed for local Ollama unless you set one |
| `SENTINEL_LLM_TIMEOUT` | seconds, default `30` |

The client is plain `urllib` (OpenAI-compatible `/chat/completions`, Anthropic `/v1/messages`, Ollama `/api/chat`), with `temperature: 0`, JSON response mode where the provider supports it, and a 1 MiB cap on the response body. No SDK is required.

**Protocol, step by step:**

1. Build `allowed_stages` and `allowed_targets` from the current state, plus a compact JSON brief: completed stages, recon summary, discovered web endpoint URL/scheme/status/title/server, skipped plugins, findings so far (ID, severity, score, title), prove status.
2. Call the model with a fixed system prompt that restates the schema and the rules.
3. Validate the raw text with `validate_action()`: it must be a single JSON object with exactly the keys `action`, `stage`, `target`, `reason`; no Markdown fences; `stage` must be in `allowed_stages`; `target` must be null or in `allowed_targets`; `reason` must be non-empty and ≤ 240 characters.
4. On the first validation failure, make **one repair attempt**: append the validator error and the rejected raw response (truncated) to the prompt and ask for a corrected object only.
5. If the second response is still invalid, or any transport/HTTP/parse error occurs, fall back to the rule planner for that step.

**What is logged.** Every decision is appended to `planner_decisions` and rendered in `report.md`: `step`, `planner`, `source` (`rule`, `llm`, `llm_repair`, or `fallback`), `stage`, `target`, `reason`, `error`, the raw model response (truncated to 800 characters), and each rejected attempt (truncated to 400 characters). Fallbacks are visible in the report; nothing is silently swallowed. `--dry-run` never contacts the LLM; it prints the rule-fallback ordering and says so.

**What `target` does.** The focus target is a recorded hint. Foreground stages still operate over all authorized endpoints; selecting a focus target does not narrow or widen the scan, and it cannot add a host that is not already a scope target or a discovered endpoint.

**Honest caveats about the LLM mode:**

- Because there is one allowed stage at each step, an LLM planner usually confirms the same sequence the rule planner would choose. Its practical value today is as an audit-friendly decision layer and an extension point; it is not yet a different scanning strategy. If you want deterministic, private runs, use the default.
- The state brief contains target-controlled strings (page titles, `Server` headers). A hostile target could try to inject instructions through them. The schema validator limits the blast radius to choosing among already-allowed stages/targets and writing a reason string; the scope engine and plugin list are not reachable from model output. Still, treat the LLM planner as an untrusted advisor, not a security boundary.
- `temperature: 0` reduces variance but does not guarantee identical output across providers or model versions. Logged decisions make any run auditable after the fact.

**Which should you use?** Rule planner for everything by default, CI, and any environment where prompts must not leave the machine. LLM planner if you are extending the agent (more stages, richer state) or specifically want model-written rationales in the decision log. The scope boundary and evidence chain are identical either way.

---

## 3. Stage details

### 3.1 Recon

For every endpoint produced by `Scope.endpoints()`:

1. Resolve the host through `Requester.resolve()` — this is a scope-checked DNS lookup, logged as `kind: "dns"`. A refusal is recorded and the endpoint is skipped.
2. Reverse-DNS the first authorized IP (`kind: "reverse_dns"`); failure is tolerated and recorded as `null`.
3. For each port, open a TCP connection, read an optional banner (short banner timeout, 0.25 s), close. Open ports are stored with banner text, `banner_bytes`, `banner_sha256`, `resolved_ip`, `elapsed_ms`; closed ports store the error.

Output state: `hosts[]`, `refused[]`, and a summary (`targets_in_scope`, `hosts_expanded`, `hosts_resolved`, `open_ports`, `open_endpoints`, `refused`, `max_threads`).

When the scope expands to more than one endpoint, recon scans endpoints concurrently with a thread pool of up to `max_threads` workers (default 4) and collects results in endpoint order, so the output is identical to a sequential run. All other stages — fingerprint, checks, prove and report — run sequentially. Network operations share the requester's thread-safe token bucket, so `rate_limit` still bounds total operations per second regardless of worker count.

### 3.2 Fingerprint

For each open port, the stage tries HTTP then HTTPS (or HTTPS first for `443, 4443, 8443, 9443, 10443`; an explicit URL scheme hint comes first) with a single `GET` to the target path. The first scheme that returns any HTTP response wins. It records:

- status and reason phrase, `<title>`, `Server`, `X-Powered-By`,
- technology hints from `Server`, `X-Powered-By`, `Via`, `X-AspNet-Version`, `X-Generator` and `<meta name="generator">`,
- full response headers as name/value pairs, `body_sha256`, `body_bytes`, `truncated`,
- for HTTPS, a TLS inspection: negotiated version and cipher, certificate fields parsed from the DER (`subject`, `issuer`, `not_before`, `not_after`, `days_remaining`, `expired`, `self_signed`, `sha256`), and explicit handshakes for TLS 1.0, 1.1, 1.2 and 1.3 to learn which versions the endpoint accepts (`protocols_supported`, `weak_protocols`). The scanner does **not** validate certificate chains against a trust store for these probes; it observes and records what the server presents.

Open ports that never speak HTTP stay in recon output (and can still trigger the dangerous-port check) but produce no web endpoint.

### 3.3 Checks

Plugins run from the registry in `sentinel/checks/__init__.py` in fixed order, which fixes finding-ID order:

1. `missing-headers`
2. `exposed-paths`
3. `directory-listing`
4. `banner-version-leak`
5. `cors-wildcard-credentials`
6. `tls-posture`
7. `default-credentials` (only when `--creds` is supplied)
8. `exposed-dangerous-ports`

Plugins with `requires_web` are skipped when fingerprint produced no web endpoints; `default-credentials` is skipped without `--creds`. Skipped plugins are listed with a reason in `report.json` (`summary.plugins_skipped`). Finding IDs are assigned after all plugins run, in emission order, and are **stable identifiers, not severity ranks**; the report sorts findings by CVSS base score (descending), then by ID. The detailed behavior of each plugin is in [`CHECK_REFERENCE.md`](CHECK_REFERENCE.md).

### 3.4 Prove

The prove stage is the core of "with receipts". Every finding carries a `proof` recipe describing how to confirm it. Prove executes that recipe again from scratch — a new request or handshake, never a copy of the check-stage response — and writes `evidence/F-###.json`.

| Proof type | Fresh operation | Confirmation kinds |
|---|---|---|
| `http` | `GET`, `HEAD` or `POST` to the finding's URL with its headers/body | `header_absent`, `header_contains`, `path_accessible`, `body_contains`, `cors_wildcard_credentials`, `default_cred_success` |
| `tcp` | New TCP connect (+ short banner read) | `tcp_open` |
| `tls` | New TLS handshake, certificate parse and protocol probes | `tls_weak_protocols`, `tls_cert_expiry` |

If the fresh operation fails to confirm (header now present, path now 404, certificate renewed, port closed, scope refusal), the finding is kept, marked `reproduced: false`, and its evidence file records the verification detail and the error. The CLI prints a warning, `report.json` counts `summary.evidence_failures`, and `report.md` lists `Reproduced: no` for that item. Nothing is quietly dropped.

### 3.5 Report

The report stage closes the audit log, then writes, in this order: `audit.json`, `findings.json`, `report.json`, `report.md`, `run.json`, and finally `manifest.json`. The Markdown report contains: header with run ID, planner, authorization; executive summary table; scope and authorization block with runtime limits; findings grouped by severity (Critical → None) with CVSS vector, proof request, reproduction flag, evidence path and SHA-256, description, "why it matters", remediation; planner decisions; stage summary with timings; refused scope actions; a collapsible full audit log table; evidence manifest table; methodology and limitations.

---

## 4. The evidence chain and manifest hashing

```
scope file ──► run ──► finding F-010 (proof recipe)
                              │
                              ▼  prove: fresh request/handshake
                    evidence/F-010.json
                              │ sha256(file)
                              ▼
        finding.evidence = {path, sha256, bytes, reproduced, timestamp, proof_type}
                              │
                              ▼  report stage writes all artifacts, then:
                        manifest.json
          ├─ artifacts[]: every file in run dir except manifest.json
          │      {path, sha256, bytes}
          └─ evidence[]: {id, path, sha256, reproduced, plugin, title}
                              │
                              ▼
                 sentinel verify <run-id|dir>
```

**Evidence file (`sentinel-rt/evidence/v1`)** fields:

| Field | Meaning |
|---|---|
| `finding_id`, `plugin`, `title`, `target` | Link back to the finding. |
| `proof_type` | `http`, `tcp` or `tls`. |
| `request_line`, `request_headers` | The exact request line (e.g. `GET /admin HTTP/1.1`) and outgoing headers used for proof. |
| `request_body`, `request_body_sha256` | Redacted request body where the proof was a POST, and the SHA-256 of the bytes actually sent. Passwords never appear. |
| `response_status`, `response_reason`, `response_headers` | Fresh response metadata (for TCP/TLS, synthetic `tcp.*` / `tls.*` header rows). |
| `body_sha256`, `body_bytes`, `body_truncated`, `body_preview` | SHA-256 of the stored response body (capped at `max_bytes`), its size, truncation flag, and a sanitised ≤ 400-character preview. For TCP this is the banner; for TLS it is the canonical JSON of `{version, cipher, cert, protocols}` (stated in `body_sha256_scope`). |
| `timestamp`, `captured_at` | Server-response timestamp (UTC, milliseconds) and the time the evidence file was built. |
| `reproduced`, `verification` | Boolean result and `{kind, passed, detail}` with a human-readable reason. |
| `request` | Method, URL, resolved IP, elapsed ms, transport error. |
| `probe`, `tls` | Full TCP probe or TLS metadata for network findings. |

**Manifest (`sentinel-rt/manifest/v1`)** is written last by `build_manifest()`:

- `artifacts[]` lists every file under the run directory except `manifest.json`, sorted by relative POSIX path, with its SHA-256 and byte size. For the 12-finding demo run that is 18 artifacts: `audit.json`, `audit.jsonl`, `findings.json`, `report.json`, `report.md`, `run.json`, plus 12 evidence files.
- `evidence[]` repeats the path/digest pairs for the evidence files so a reader can check findings against artifacts.
- `hash_scope` states the rule in words: "all files in the run directory except manifest.json".

**`sentinel verify`** re-computes everything:

1. Load `manifest.json`; fail if missing, unreadable, malformed or not `sha256`.
2. Reject unsafe artifact paths (absolute or containing `..`) and any attempt to list `manifest.json` itself.
3. For each listed artifact: must exist, SHA-256 must match, byte size must match.
4. Each `evidence[]` entry must correspond to a listed artifact with the same digest.
5. Any file present in the run directory that is not listed is an issue ("unexpected file not covered by manifest").
6. Exit 0 with `OK: N artifacts verified ...` or exit 1 with the issue list; `--json` prints the structured result.

**What this proves and what it does not.** It proves that the run folder is internally consistent with its manifest: nothing listed was changed, removed or added after the manifest was written. `manifest.json` cannot hash itself, and there is no signing key. If an attacker can rewrite the entire run folder, they can rewrite the manifest too. For tamper-evidence against that, anchor `sha256(manifest.json)` somewhere the attacker does not control (ticket comment, CI log, chat message, signed commit, WORM bucket). Two practical consequences follow: do not edit evidence or report files after a run (verify will fail by design), and treat `manifest.json`'s own digest as the value you publish.

**Credential handling.** Default-credential findings send the operator-supplied password in the proof request, but the in-memory copy lives under `proof.secret_body_obj` and is removed from every artifact by `strip_secret_keys()` (which drops `secret_body_obj` and any key starting with `_`). None of the JSON artifacts (`report.*`, `findings.json`, `run.json`, `evidence/*.json`, `audit.*`) contain the password: `details` records only the username, statuses and body hashes, and the audit log records method/URL/status/bytes but never request bodies. The password does appear in your shell history and process list when you pass `--creds user:pass`, so handle that command line with the same care as any other secret.

---

## 5. CVSS scoring approach

Every finding gets a CVSS v3.1 vector chosen by its plugin for that weakness class. The score is **computed** from the vector by `sentinel/cvss.py`; nothing is hard-coded to a number.

**Vector validation.** The parser accepts only `CVSS:3.1/` vectors containing exactly the eight base metrics in canonical order `AV/AC/PR/UI/S/C/I/A`. Unknown metrics (including temporal or environmental ones), duplicates, malformed parts, missing metrics and invalid values raise `CVSSError`. The stored vector is the canonicalised form.

**Arithmetic (CVSS v3.1 specification):**

- `ISS = 1 − (1 − C)(1 − I)(1 − A)`
- Scope Unchanged: `Impact = 6.42 × ISS`
- Scope Changed: `Impact = 7.52 × (ISS − 0.029) − 3.25 × (ISS − 0.02)^15`
- `Exploitability = 8.22 × AV × AC × PR × UI`, using the Scope-Changed privilege weights (`PR:L = 0.68`, `PR:H = 0.50`) when `S:C`, otherwise (`0.62`, `0.27`).
- If `Impact ≤ 0`, base = 0.0. Otherwise `base = Roundup(min(1.08 × (Impact + Exploitability), 10))` for Scope Changed, `Roundup(min(Impact + Exploitability, 10))` for Scope Unchanged, where `Roundup` is the official Appendix A "smallest one-decimal number ≥ input" function.
- Severity bands: `0.0` None, `0.1–3.9` Low, `4.0–6.9` Medium, `7.0–8.9` High, `9.0–10.0` Critical.

**How vectors are chosen (and their limits).** Each plugin author picks a vector that describes the weakness as observed, usually with conservative exploitability:

- Missing headers are defence-in-depth gaps, scored Low (3.1) except CSP (6.1) and X-Frame-Options (4.3), which are Medium; HSTS is only assessed on HTTPS.
- Version banner leak is 5.3 (informational value, no direct impact metric), directory listing 5.3, exposed `/admin` 6.5, exposed `/.git/config` or `/.env` 7.5.
- CORS wildcard plus credentials is scored 6.1 with `AC:H` and `S:C`, reflecting that compliant browsers ignore `*` for credentialed requests while other clients and the unsafe trust policy remain a real risk.
- Legacy TLS protocol support (TLS 1.0/1.1) is 5.9 Medium; certificate expiry within 30 days is 3.1 Low.
- Accepted default credentials are 9.8 Critical; dangerous open ports range from 7.5 (FTP, VNC, Memcached) through 8.1 (databases, RDP, SMB) to 9.8 (Telnet, Docker API, Redis, Elasticsearch, MongoDB).

The scores are **base scores only**: no temporal (exploit maturity, remediation level) and no environmental metrics are applied, and compensating controls (a WAF, network segmentation, MFA in front of `/admin`) are not modeled. Treat the score as a consistent triage signal, not a verdict. Because the vector and the arithmetic are both in the artifacts, any reader can recompute a score independently.

In the report, `summary.max_cvss` is the highest base score and `summary.risk_rating` is the highest severity bucket that has at least one finding. Severity grouping in `report.md` drives reading order; findings inside a bucket are ordered by score then ID.

---

## 6. False positives, baselines and what "reproduced" means

**Baselines before belief.** Two checks are especially prone to noise and both use a negative control:

- `exposed-paths` first requests a random miss path `/sentinel-rt-not-found-<12 hex>`. A candidate path is only a finding if it returns 2xx, satisfies its content indicator (when the wordlist entry has one), **and** is distinguishable from the miss response: same status *and* same body hash is a soft-404, and same status with body length within ±16 bytes is also treated as a catch-all.
- `default-credentials` first posts a random invalid username/password. A supplied credential pair must return 2xx and either a different status from the baseline or a different body that contains a recognised success marker (`"token"`, `"access_token"`, `"authenticated": true`, `"session"`, `"role"`).

**Strict conditions elsewhere.** `missing-headers` skips X-Frame-Options when the CSP contains `frame-ancestors`; `banner-version-leak` only fires when `Server` or `X-Powered-By` contains a dotted version number; `cors-wildcard-credentials` requires both `Access-Control-Allow-Origin: *` and `Access-Control-Allow-Credentials: true`; `tls-posture` only fires when a legacy handshake genuinely succeeds or `days_remaining < 30`; `exposed-dangerous-ports` reports reachability only and says so in the finding text.

**Re-check is the final gate.** A finding that does not reproduce on the prove stage is flagged, never silently discarded. A `reproduced: true` on an open port means "TCP reachability confirmed on a fresh connect", not "the service is unauthenticated". A `reproduced: true` on a default credential means "the login API accepted those credentials twice". Ephemeral conditions (a server restarting between check and prove) are exactly what the flag is designed to expose.

**Known noise and non-bugs.**

- Header findings are per endpoint and per missing header: one endpoint without hardening can produce six findings, and five endpoints can produce thirty. That is complete, not duplicated in error.
- A 403 on `/admin` is not reported by `exposed-paths` (it requires 2xx), even though a reachable login page may still be interesting context; that is a deliberate low-noise choice, not an oversight.
- Path findings match the wordlist in `sentinel/data/paths.json` only. A sensitive file that is not in the list is not discovered.
- `exposed-dangerous-ports` fires for any open TCP port in its fixed map, regardless of what banner it returns; the banner is recorded as supporting detail.
- The tool does not detect or report findings in areas it does not test (injection, access control, business logic, authenticated crawling). No findings does not mean no vulnerabilities; it means none of the eight plugins observed anything.

---

## 7. Rate limiting, safety and bounded work

**One choke point.** All target traffic goes through `Requester` (`sentinel/requester.py`). There is no other socket code in stages or plugins.

**Token bucket.** `Requester` owns a thread-safe `TokenBucket` with rate = `scope.rate_limit` operations per second and capacity = `max(1, rate)` (a small initial burst). `acquire()` sleeps until a token is available. Tokens are acquired for DNS resolves, TCP probes, TLS handshakes (including each individual protocol probe), and every HTTP request. With the default `rate_limit: 5.0`, a run makes at most about five network operations per second after its initial burst; the lab scope uses 25 for a snappy demo.

**Method and header allowlist.** HTTP methods are limited to `GET`, `HEAD` and `POST`. `POST` is used only by the opt-in `default-credentials` plugin. Callers cannot override `Host`, `Content-Length`, `Connection`, `Transfer-Encoding`, `Accept-Encoding`, `Proxy-Connection` or `Upgrade`, and header names/values with CR, LF or NUL are rejected.

**Bounded everything.**

| Bound | Default | Where |
|---|---|---|
| Per-socket timeout | `timeout`, 5 s (TLS protocol probes cap at 3 s) | scope / requester |
| Response body | `max_bytes`, 128 KiB (+1 byte to detect truncation) | requester |
| Redirects followed (when enabled) | 3 | requester |
| Banner read | 0.25 s | requester |
| CIDR expansion | `max_hosts`, 256 hosts | scope |
| Path probes per endpoint | 13 entries in `sentinel/data/paths.json` + 1 miss baseline | exposed-paths |
| Directory probes per endpoint | 6 paths | directory-listing |
| TLS protocol probes per HTTPS endpoint | 4 (TLS 1.0–1.3), repeated at prove for TLS findings | requester / prove |
| LLM response | 1 MiB | planners |

**Nothing destructive.** No exploit payloads, no SQL injection, no command injection, no file upload, no fuzzing, no password brute force (only the credential pairs you explicitly pass with `--creds`), no PUT/DELETE/PATCH, no data modification. The bundled lab is deliberately vulnerable and loopback-only, meant for demonstration.

**The scope engine is the boundary.** Rate limits and allowlists reduce accidents; the scope engine is what turns "out of scope" into a refusal. See [`SCOPE_FILE.md`](SCOPE_FILE.md).

---

## 8. Reproducibility

**Run identity.** Each run gets an ID like `20261225-034255-65fa96`: UTC timestamp plus six random hex characters, allocated with an exclusive directory create under `--out` (default `runs/`). The run directory is self-contained.

**What is deterministic.** With the rule planner and an unchanged target: the endpoint list, stage order, finding set, finding IDs, vectors, base scores, severities, order in the report, and the structure of every JSON document. The report embeds everything needed to interpret the run: scope metadata (targets, excludes, ports, limits, `authorized_by`, `engagement`), planner decisions with reasons, stage summaries and timings, the full audit log and the list of refused operations.

**What legitimately varies between runs.** Timestamps, run ID, elapsed times, resolved IP order for multi-homed names, dynamic response bodies and therefore their hashes and lengths, certificate `days_remaining`, and anything the target changes between runs. With `--planner llm`, the model's chosen rationale and possibly its stage choices vary (logged in `planner_decisions`).

**Replaying a run by hand.** Evidence files contain the request line, outgoing headers, redacted body, timestamp and resolved IP. For an HTTP finding you can reproduce the check with the same request against the same target and compare status, headers or body SHA-256. For a TLS finding, compare the negotiated protocol set and certificate `notAfter`. The built-in lab is the one target that is guaranteed not to change under you, which makes it the reference environment for experiments.

**Integrity over time.** `sentinel verify runs/<run-id>` is the one-command integrity check. Keep the run directory read-only after the report is written; copy it, archive it, or hash `manifest.json` into your own system of record.

**Tooling versions.** Artifacts stamp `tool.name` and `tool.version` (`0.1.0`) in `report.json` and `run.json`, and name their schemas (`sentinel-rt/report/v1`, `sentinel-rt/run/v1`, `sentinel-rt/audit/v1`, `sentinel-rt/findings/v1`, `sentinel-rt/evidence/v1`, `sentinel-rt/manifest/v1`), so a reader can tell which format they are holding.

---

## 9. Limitations

- **Coverage is intentionally narrow.** Eight plugins, thirteen sensitive paths, six directory paths, thirteen dangerous ports. It is a posture check with receipts, not a full penetration test.
- **HTTP only for web checks.** No JavaScript execution, no authenticated crawling, no API schema fuzzing, no session testing.
- **TLS observation, not validation.** Certificate chains, hostname binding and cipher suite strength beyond protocol version are not judged; expired/near-expiry certificates and TLS 1.0/1.1 acceptance are.
- **Concurrency is limited to recon.** `max_threads` caps how many endpoints recon discovers in parallel; fingerprint, checks, prove and report run sequentially, so large web scopes are paced by `rate_limit` rather than CPU.
- **Base CVSS only, fixed vectors.** Scores are not tailored per target context and carry no temporal or environmental metrics.
- **Scope is an application-layer guard.** It does not replace egress firewall rules, and `sentinel scan` runs without a reviewable scope file.
- **LLM planner is a chooser, not a brain.** Today it picks among stages that are already forced by the option list; its main value is the audited decision trail and the extension point.
- **Integrity, not authenticity.** The manifest has no signature; anchor its hash externally if tamper-evidence matters.

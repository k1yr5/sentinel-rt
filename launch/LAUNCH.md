# sentinel-rt launch kit

A copy-paste-ready set of posts for the Dec 2026 launch. Replace `REPO_URL` with the final repository URL before posting, and attach `assets/social-preview.svg` (or a PNG render) where a card image is supported.

**Facts you can cite from the committed demo run** (`examples/demo-run/`, run `20261225-042132-9d370b`, generated locally against the built-in loopback lab):

- 12 findings: 1 Critical, 1 High, 7 Medium, 3 Low
- 12/12 reproduced on a fresh request; 39 audited network events; 0 refusals
- 18 artifacts hashed in `manifest.json`; `sentinel verify` passes offline
- 0 external network calls, 0 runtime dependencies, Python 3.10+ stdlib only
- 119 passing tests; live lab smoke run in CI

---

## 5 title hooks

1. **Your pentest should come with receipts. Here is one command that proves every finding.**
2. **Show HN: sentinel-rt — a self-hosted pentest agent that re-proves every finding**
3. **I built a scope-enforced security scanner where every finding has a SHA-256 receipt**
4. **No LLM required, no dependencies: 12 reproducible findings on localhost in under 60 seconds**
5. **Stop trusting scanner screenshots: scope file in, evidence-backed report out**

Alternates for A/B testing:

- The autonomous pentest wave needs an audit trail. This one fits in a scope file and the Python standard library.
- We have ARTEX and Decepticon. Do we have a pentest report an auditor can replay offline?
- 12 findings, 12 receipts: a small, honest take on autonomous pentesting

---

## Show HN

**Title:** Show HN: Sentinel-rt – a pentest agent that comes with receipts

**URL:** `REPO_URL`

**First comment (post immediately after submitting):**

Hi HN — I built `sentinel-rt`, a small self-hosted security posture scanner with one opinion: a finding is not a result until someone can re-check it.

It takes a `scope.json` (targets, excludes, ports, rate limit, `authorized_by`), runs five stages — recon, fingerprint, checks, prove, report — and writes a Markdown + JSON report. The part I care about is the `prove` stage: every finding is re-requested through the same scope-enforced requester, and the run saves the request line, response headers, body SHA-256 and timestamp in `evidence/<id>.json`. A `manifest.json` hashes every artifact, and `sentinel verify <runId>` re-hashes the run offline and fails on modified, missing or unexpected files.

A few choices that shaped it:

- **Scope is enforced below the planner.** Every DNS lookup, TCP connect, HTTP request and TLS handshake goes through one requester. Hosts, resolved IPs and ports must be in an allow rule; exclusions always win; loopback is never implicit; redirects are re-checked; refusals are logged with reasons. There is no `--force`.
- **The default planner is a deterministic rule planner, not an LLM.** It branches on real state: no open ports skips fingerprint/checks/prove; no findings skips prove. An optional LLM planner (OpenAI-compatible, Anthropic, Ollama via plain `urllib`) can pick the next stage from a strict JSON schema. Bad output gets one repair attempt, then falls back to the rule plan, and every decision is logged.
- **Python standard library only.** No SDKs, no database, no Docker. `python -m pip install -e .` and Python 3.10+.
- **Safe checks, not an exploit framework.** Eight plugins: security headers, an exposed-path wordlist with soft-404 baselining, directory listing, server banner versions, CORS wildcard+credentials, TLS legacy protocols/cert expiry, an opt-in-only `--creds` default-credential probe, and dangerous open-port mapping. No brute force, no payloads.

The 60-second demo has no internet dependency:

```bash
pip install -e .
sentinel lab up
sentinel run --scope examples/scope.json --creds admin:admin
sentinel verify <runId>
sentinel lab down
```

That produced 12 findings (1 Critical, 1 High, 7 Medium, 3 Low), 12/12 reproduced, 39 audited requests, and 18 artifacts hashed. The actual run is committed in `examples/demo-run/`, so you can run `sentinel verify examples/demo-run` without scanning anything.

What it is not: it does not find injection, XSS, SSRF, access control or logic bugs; open-port findings prove reachability, not exploitability; and `verify` is integrity against the manifest, not a signature against someone who rewrites everything. ARTEX and Decepticon are far more ambitious offensive platforms — I wrote up an honest comparison in `docs/COMPARISON.md`.

I would value feedback on three things: (1) is the evidence format missing something an auditor would want, (2) are the CVSS vectors defensible or inflated for header/CORS findings, and (3) which safe, provable checks belong next? Issues and "this is wrong because…" comments are equally welcome.

---

## X / Twitter thread

**1/** Your pentest should come with receipts.

I built sentinel-rt: a self-hosted, scope-enforced security scanner that re-proves every finding and seals the run with a SHA-256 manifest.

12 findings on localhost. 12 receipts. 0 internet. 0 dependencies. 🧵

**2/** Most scanners stop at "I saw something."

sentinel-rt adds a `prove` stage. For every finding it re-issues the request and captures:

• request line + headers
• response status + headers
• body SHA-256
• timestamp
• reproduced: true/false

**3/** Then `sentinel verify <runId>` re-hashes every artifact against manifest.json.

Tampered evidence? Missing report? Extra file? It fails and exits non-zero.

You can verify the committed demo run offline right now:

`sentinel verify examples/demo-run`

**4/** The 60-second demo needs no internet and no model:

```
sentinel lab up
sentinel run --scope examples/scope.json --creds admin:admin
sentinel verify <runId>
sentinel lab down
```

Result: 12 findings (1 Critical, 1 High, 7 Medium, 3 Low), 12/12 reproduced, 39 audited events.

**5/** The part I'm proudest of is what the LLM CANNOT do.

Every DNS lookup, TCP connect, HTTP request and TLS handshake runs through one scope-enforced requester.

Hosts, resolved IPs and ports must be allowed. Excludes always win. Loopback is explicit. Redirects re-checked. Refusals logged with reasons.

**6/** Default planner is deterministic and offline: rule -> adaptive branches (no open ports? go straight to report; no findings? skip prove).

Optional `--planner llm` supports OpenAI-compatible, Anthropic and Ollama over plain urllib. Strict JSON schema. Invalid output gets one repair, then falls back to rule. Every decision is logged.

**7/** Core is Python 3.10+ stdlib only. No SDKs, no Postgres, no Docker.

Safe plugins: missing headers, exposed paths (.git/config, /admin, /server-status…), directory listing, banner version leak, CORS wildcard+credentials, TLS protocol/cert expiry, opt-in default creds, dangerous open ports.

**8/** It is NOT a full pentest platform. No SQLi/XSS/SSRF/IDOR. Open port ≠ exploitable. `verify` checks integrity, not identity.

If you want a fast, auditable first pass — with receipts — star it, break it, and tell me which checks belong next.

`REPO_URL`

---

## Reddit — r/netsec

**Title:** sentinel-rt: a scope-enforced posture scanner that re-proves every finding and hashes the run (stdlib Python, local lab included)

**Body:**

*Disclosure: I am the author. The project is MIT-licensed and has no paid tier. If this belongs in the monthly tools thread instead, I am happy to move it.*

I have been frustrated by how much scanner output is taken on faith. A screenshot or a line in a PDF is not something a reviewer can re-run. So I built `sentinel-rt`: a deliberately small, non-exploitative assessment orchestrator whose main design goal is that every claim can be checked offline.

**How it works**

`scope.json` (targets, excludes, ports, rate limit, `max_threads`, `authorized_by`, engagement) → planner → `recon` → `fingerprint` → `checks` → `prove` → `report`.

- **Scope engine:** one requester handles every DNS lookup, TCP connect, HTTP request and TLS handshake. Each host/port is resolved and every address must be covered by an allow rule for that port. Exclusions beat inclusions, including hostname excludes resolved to IPs. Loopback must be listed explicitly. Redirects are re-checked. Connections are pinned to the authorized IP while keeping Host/SNI. Refusals are logged with the rule that caused them.
- **Authorization gate:** `run` refuses a scope with empty `authorized_by` (exit 2) before creating a run directory or opening a socket. `--dry-run` is offline in the strict sense: no sockets, no DNS, no LLM call, no files.
- **Checks (8, all safe):** missing CSP/XFO/XCTO/Referrer-Policy/Permissions-Policy and HSTS on HTTPS; 13-entry exposed-path wordlist with a random miss baseline for status/length/body-hash soft-404 rejection; directory listing markers; Server/X-Powered-By version banners; CORS `*` + credentials; TLS 1.0/1.1 and cert expiry; opt-in-only default credentials via `--creds`; dangerous port mapping (21, 23, 445, 3389, 6379, 27017, 9200, and a few more).
- **Proof:** the `prove` stage re-requests every finding through the same requester and writes `evidence/F-###.json` with request line, request headers, response status/headers, body SHA-256, timestamp and a confirmation result. Network findings use protocol-level receipts (fresh TCP connect + banner hash, fresh TLS handshake/cert metadata hash). Default-credential passwords are redacted in artifacts.
- **Report + manifest:** CVSS v3.1 base scores are computed from vectors by an in-tree implementation; findings are sorted by score; Markdown + JSON both contain the full request audit log. `manifest.json` hashes every artifact except itself; `sentinel verify` re-hashes and fails on modified, missing or extra files.

**Demo (real, committed outputs):** `sentinel lab up`, then `sentinel run --scope examples/scope.json --creds admin:admin` gives 12 findings (1 Critical, 1 High, 7 Medium, 3 Low), 12/12 reproduced, 39 audited events, 0 external traffic. `examples/demo-run/` contains the report, evidence and manifest; `sentinel verify examples/demo-run` checks them offline. There is an optional HTTPS lab variant with a bundled near-expiry self-signed cert that adds HSTS and TLS expiry findings.

**Planner:** default is a deterministic rule planner with adaptive branches (no open ports → report; no findings → skip prove). Optional LLM planner supports OpenAI-compatible, Anthropic and Ollama via `urllib`; it only chooses the next allowed stage from a strict JSON schema. Invalid output gets one repair attempt, then falls back to the rule plan; every decision is in the report.

**Limitations, stated plainly:** this is a posture scanner, not a pentest. It does not test injection, XSS, SSRF, access control, logic flaws or anything requiring exploitation. Header/banner findings are heuristic and CVSS vectors are per-finding-type judgements documented in `docs/CHECK_REFERENCE.md`; I would genuinely like pushback on the CORS and missing-header scores. Open-port findings prove reachability, not that a service is unauthenticated. `verify` is integrity, not a signature.

**Links:** `REPO_URL` · `docs/METHODOLOGY.md` · `docs/CHECK_REFERENCE.md` · `docs/COMPARISON.md` (honest comparison with ARTEX, Decepticon, nuclei, ZAP baseline, nikto) · 119-test suite (`python -m unittest discover -s tests -v`).

Feedback I am looking for: flaws in the scope-enforcement model, missing evidence fields, and arguments about severity calibration. What would make you trust or reject a finding like this?

---

## Reddit — r/AskNetsec

**Title:** How do you verify a pentest/scanner finding before you believe it? (I built a small tool that re-requests every finding and hashes the proof)

**Body:**

I keep running into the same gap when reviewing scanner output, internal reports or AI-agent "findings": the claim is easy to share, but the evidence is a screenshot or a line in a PDF. Re-running it is manual, and "trust me, it was there" is not something I want to forward to an auditor.

I tried a small experiment called `sentinel-rt`. It takes a scope file with an explicit `authorized_by`, runs recon → fingerprint → safe checks, then a **prove** stage that re-requests each finding and stores request line, response headers, body SHA-256 and timestamp under `evidence/`. A `manifest.json` hashes the run; `sentinel verify` re-hashes it offline and fails if anything changed, went missing or was added.

It is intentionally boring in the places that matter:

- stdlib-only Python 3.10+, no LLM required, no cloud calls; the rule planner is deterministic;
- every network operation goes through one scope-enforced requester — allow/exclude checked against resolved IPs and ports, exclusions always win, loopback explicit, redirects re-checked, refusals logged with reasons;
- checks are safe and limited: missing security headers, a small exposed-path wordlist with soft-404 baseline, directory listing, version banners, CORS wildcard+credentials, TLS legacy protocols/cert expiry, dangerous open ports, and an opt-in `--creds` default-credential probe;
- a local deliberately vulnerable lab gives 12 real reproduced findings in under a minute with no internet, so you can see exactly what the evidence looks like.

Honest limits: it does not test injection, XSS, SSRF, access control or business logic; it is a first-pass posture check with receipts, not a pentest replacement. The optional LLM planner only picks the next allowed stage and falls back to rules when its JSON is invalid.

Questions for this community:

1. When you receive a finding, what evidence would you need to accept it without re-running the tool yourself?
2. Is a SHA-256 manifest + offline `verify` useful in your workflow, or is a signed attestation the minimum bar?
3. For header/CORS findings, how do you avoid severity inflation while keeping the report actionable?

Repo and the full real lab run are here: `REPO_URL` (MIT, no paid tier; I am the author). Happy to share the raw evidence JSON if useful.

---

## Reddit — r/selfhosted

**Title:** sentinel-rt: a self-hosted, zero-dependency security checker for your own services — every finding gets a fresh proof and a verifiable manifest

**Body:**

I wanted a lightweight security check I could run against my own staging/homelab services before exposing them, without standing up Postgres, a browser stack or sending target data to a hosted scanner. Everything I found was either a big platform or produced output I could not easily verify. So I built `sentinel-rt` (MIT).

**Why it might fit a self-hosted stack**

- **Python 3.10+ standard library only.** No third-party packages, no database, no Docker requirement. `pip install -e .` and go.
- **Works with no model and no outbound internet.** The default rule planner is deterministic and offline. An LLM planner (OpenAI-compatible, Anthropic, or local Ollama) is optional — if you point it at local Ollama, nothing needs to leave the box. The LLM never touches the target; it only picks the next allowed stage and falls back to rules on bad output.
- **Scope isn't an honour system.** A `scope.json` lists allowed hosts/CIDRs/URLs, excludes, ports, rate limit, `max_threads`, `authorized_by` and engagement. Loopback is not implicit; exclusions always win; every resolved IP and port is checked before DNS/TCP/HTTP/TLS activity; redirects are re-checked; refusals are logged with reasons. `run` refuses an empty `authorized_by` before opening a socket.
- **Receipts you can verify on a NAS or laptop.** Every finding is re-requested by a `prove` stage; evidence files hold the request line, response headers, body SHA-256 and timestamp. A SHA-256 manifest covers the whole run; `sentinel verify <runId>` re-hashes offline and fails on changes, missing files or extra files.
- **Safe by design.** No exploitation or fuzzing. 8 plugins: security headers, exposed sensitive paths (.git/config, /admin, /server-status, etc. with soft-404 filtering), directory listing, server version banners, CORS wildcard+credentials, TLS 1.0/1.1 and certificate expiry, dangerous open-port mapping, and an opt-in-only default-credential probe (`--creds`). GET/HEAD/POST allowlist, per-response byte cap, timeouts, token-bucket rate limit.

**Quick local demo (no internet needed):**

```bash
pip install -e .
sentinel lab up
sentinel run --scope examples/scope.json --creds admin:admin
sentinel verify <runId>
sentinel lab down
```

The built-in lab is a tiny loopback-only misconfigured server. The real run gave 12 findings (1 Critical, 1 High, 7 Medium, 3 Low), all 12 reproduced, 39 audited events, 18 hashed artifacts. The outputs are committed so you can check them without running anything: `sentinel verify examples/demo-run`.

**What it is not:** it will not find SQL injection, XSS, SSRF, access-control bugs or business-logic flaws. It is a pre-exposure posture baseline with an audit trail — useful before you publish a reverse proxy or in a homelab CI job, not a replacement for a real pentest. `verify` proves the run matches its manifest, not that the author couldn't rewrite both.

Repo + docs (scope file reference, comparison with ARTEX/Decepticon/nuclei/ZAP/nikto, provider setup, FAQ): `REPO_URL`. I am the author; feedback on what safe checks or report formats would make this more useful for self-hosters is very welcome.

---

## Short replies / one-liners (for comments and DMs)

- "The report is Markdown + JSON; the evidence is 12 JSON files with request line, headers, body SHA-256 and timestamp; the manifest hashes all 18 artifacts; `sentinel verify examples/demo-run` re-hashes them offline."
- "No, the LLM can't touch the target. It picks the next allowed stage from a strict JSON schema; invalid output gets one repair and then falls back to the deterministic rule plan. The scope engine sits under both planners."
- "It's stdlib-only on purpose. If a scanner can't be installed with one `pip install -e .` and read in an afternoon, it won't get used for a pre-deploy check."
- "It does not exploit anything. Open-port findings prove reachability; header and banner findings are heuristic; CVSS vectors are documented per finding type and I'd like pushback on them."

---

## Launch checklist

- [ ] Replace `REPO_URL` above and the README clone URL with the real repository URL.
- [ ] Confirm `sentinel verify examples/demo-run` passes and the README demo run ID matches the committed `examples/demo-run/` (regenerate the demo if the tool changed since).
- [ ] Upload `assets/social-preview.svg` (or a PNG export) as the GitHub social preview.
- [ ] Confirm the latest CI run is green on `main`.
- [ ] Post Show HN first (US morning, weekday), then wait before cross-posting to Reddit.
- [ ] Read each subreddit's self-promotion rules before posting; disclose authorship every time and answer criticism with data, not defensiveness.
- [ ] Do not run `sentinel-rt` against any system you do not own or have written authorization to test.

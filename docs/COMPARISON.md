# How sentinel-rt compares

The autonomous pentest space is crowded at the top and mature at the bottom. ARTEX and Decepticon are large, LLM-driven offensive agent stacks; nuclei, OWASP ZAP baseline and nikto are established scanners with years of rules behind them. `sentinel-rt` is none of those. It is a small, zero-dependency, scope-enforced posture scanner whose differentiator is the evidence chain: every finding is re-proven on a fresh request and sealed under a SHA-256 manifest you can verify offline.

This comparison is written to be useful, not flattering. Each section says where the other tool is the better choice. Facts about other projects are as of **2026-12-25** and come from their public documentation, repositories and coverage; these projects move quickly, so check the linked sources before making a decision.

| | **sentinel-rt** | **ARTEX** | **Decepticon** | **nuclei** | **OWASP ZAP baseline** | **nikto** |
|---|---|---|---|---|---|---|
| **What it is** | Scope-enforced posture scanner with a planner loop and receipts | Self-hosted multi-agent AI pentest system (Go + Next.js + PostgreSQL) | Autonomous red-team agent stack (Python CLI + Docker Compose; Rust runtime in progress) | Template-driven vulnerability scanner (Go) | Passive/safe CI web app scan mode of ZAP (Java) | Classic Perl web server scanner |
| **License** | MIT | AGPL-3.0 | Apache-2.0 | MIT | Apache-2.0 | GPLv2 |
| **Install footprint** | Python 3.10+, stdlib only; no install step required beyond the package | Go binary, PostgreSQL, LLM provider keys, web UI | Docker + Compose stack (LiteLLM, Postgres, Neo4j, LangGraph, sandbox) + LLM keys | Single Go binary; templates fetched or vendored | Java / Docker image | Perl + bundled/OS libs |
| **LLM required?** | No. Rule planner is default; LLM planner optional (`--planner llm`) | Yes — multi-agent LLM core | Yes — LLM-driven agents | No | No | No |
| **What the LLM decides** | Next stage (schema-locked, one valid option per step) and a reason | Goals, tool selection, multi-step offensive actions | Plans, tool use, specialist agent delegation | n/a | n/a | n/a |
| **Scope model** | Scope file is a hard boundary in the network layer; excludes win; authorization gate; every refusal logged | Engagement/scope configuration; enforcement details vary by fork | Rules of engagement file + sandbox network boundary | Target list (`-u`, `-l`); no scope engine | Target URL / context; CI invocation | Target host flag; no scope file |
| **Fails closed on missing/empty scope?** | Yes: empty `targets` is a load error, empty `authorized_by` refuses the run, every resolve/connect/request/TLS handshake re-checks scope | Configured per engagement; audit the specific build | Yes today; a Dec 2026 fail-open RoE bug (issue #1446) was fixed the same day in PR #1458 | n/a | n/a | n/a |
| **Default posture** | Non-destructive: GET/HEAD/POST only, POST only for opt-in `--creds`; no exploitation, fuzzing or brute force | Offensive: real tools, exploitation, post-exploitation possible (vendor safety study blocked 20% of commands as unsafe) | Offensive red team: C2, AD, credential and exploit tooling on demand | Mixed: depends entirely on templates you run; can be intrusive | Safe: passive rules plus non-attack active checks | Active but non-exploiting; can be noisy |
| **Web misconfig checks** | 8 focused plugins (headers, 13 paths, dir listing, banner, CORS, TLS, default creds, dangerous ports) | Broad, LLM-orchestrated tool coverage | Broad, multi-agent red-team coverage | Thousands of community templates across web, network, cloud, TLS | Broad passive rule set + baseline active rules | Large signature DB of files, CGIs, misconfigurations, outdated servers |
| **TLS protocol/cert expiry audit** | Yes: TLS 1.0/1.1 handshakes, cert expiry within 30 days | Via tooling chosen by agents | Via tooling chosen by agents | Yes via SSL/TLS templates | Limited (passive/active web rules; not a cert inventory tool) | Incidental SSL observations; not a protocol audit tool |
| **Dangerous-port mapping** | 13 curated ports, reachability proof | Broader network recon via agents/tools | Broader network recon and exploitation | Port/service templates exist | No | No |
| **Exploitation / vuln validation** | None — by design | Yes | Yes | Some templates include exploit-like checks | Mostly non-attack in baseline mode; ZAP full scan can actively attack | No |
| **Per-finding fresh proof** | Yes: every finding re-requested/re-handshaked; `reproduced: true/false`; evidence JSON | Findings bound to assets and HTTP traffic in a graph/database | Findings persisted to workspace and knowledge graph | No (template match output) | No (alert list) | No |
| **Tamper-evident artifact manifest + verifier** | Yes: SHA-256 manifest over every run artifact; `sentinel verify` | Not documented as a per-run hash manifest | Not documented as a per-run hash manifest | JSON/JSONL/SARIF output | HTML/JSON/MD/XML reports | CSV/HTML/XML/TXT output |
| **Scoring** | CVSS v3.1 base score computed from each finding's vector | Finding evidence + agent scoring; check your build | Findings + benchmark results; check your build | Severity field from template metadata | Risk + confidence levels; no CVSS vector computation | Risk categories / OSVDB-style items |
| **Full audit log of network ops** | Yes, `audit.jsonl` + `audit.json`, refusals included | Run/task logs in DB/UI | Logs per agent/stack component | Scan logs, no scope-decision audit | Scan log / alert records | CLI output / reports |
| **Built-in vulnerable lab** | Yes: loopback stdlib HTTP(+TLS) lab, one command | Setup per its install guides | Setup per its install guides | Needs an external target | Needs an external target | Needs an external target |
| **Best for** | Auditable, safe, low-friction baseline checks and CI gates with verifiable receipts | Broad autonomous offensive testing where you can host the stack | Red-team benchmark-grade offensive autonomy in Docker | Fast template-driven scanning at scale | Established passive web scanning in CI | Quick legacy web server hygiene checks |

---

## ARTEX

**What it is.** A self-hosted, model-agnostic AI penetration testing system: a planner explores, workers run real tools, and results are accumulated as assets and findings in a graph. The actively maintained community continuation (`BaaRai/ARTEX`, AGPL-3.0) follows the original `Autumn-27/ARTEX` project; the Go binary ships a Next.js frontend and uses PostgreSQL. Its own documentation describes enabling an attack to go "from reconnaissance through intrusion to data exfiltration". An XBOW safety study published in December 2026 reported that a production safety checker blocked 1,105 of 5,525 ARTEX commands (20%) as unsafe.

**Where ARTEX wins.**

- **Depth and breadth.** Real exploitation, multi-step offensive reasoning, broad tool use. `sentinel-rt` will never follow a foothold, pivot, or exploit a bug.
- **A real autonomous planner.** Its agent decides goals and tools; `sentinel-rt`'s LLM planner only chooses among stages the engine already allows.
- **Ecosystem and community.** A UI, a database of findings, and a much larger contributor base.

**Where sentinel-rt differs.**

- **Attack surface of the tool itself.** ARTEX needs an LLM, a database and a web UI; an agent with shell-level tool access can be talked into unsafe actions. `sentinel-rt` has eight fixed safe plugins, no shell, no exploit payloads, stdlib only, and its LLM (if enabled) cannot choose targets or commands.
- **Boundary and receipts.** `sentinel-rt` makes the scope file a network-layer gate that fails closed, logs every refusal, re-verifies every finding and seals the run with a SHA-256 manifest. ARTEX's evidence binding is graph-based and platform-dependent; it is not a per-run offline-verifiable manifest.
- **Deployment cost.** One `pip install -e .` and a Python interpreter versus Postgres, an LLM provider and the stack. For "did staging lose its security headers or expose `.git` before tomorrow's deploy?", ARTEX is a sledgehammer and a data-governance question; `sentinel-rt` is a one-minute check.

**Choose ARTEX when** you need genuine offensive coverage and have the authorization, infrastructure and supervision to run an LLM-driven attack platform responsibly. **Choose sentinel-rt when** you need a safe, auditable, deterministic baseline whose claims someone else can verify.

---

## Decepticon

**What it is.** An autonomous red-team agent from BitterSecurity (Apache-2.0). The installable release is a Python CLI backed by a Docker Compose stack (LiteLLM, PostgreSQL, Neo4j, Skillogy, LangGraph, sandbox); a Rust runtime is in progress. It uses specialist agents, persists findings to a workspace and knowledge graph, and reports very strong results on the public XBOW validation benchmark (102/104, ~98%). Specialist workloads such as BloodHound CE, Sliver C2 and reverse-engineering tooling start on demand.

**Where Decepticon wins.**

- **Offensive capability and benchmark evidence.** It is built for real red-team work and has public benchmark numbers; `sentinel-rt` has no offensive capability and no benchmark aspirations.
- **Knowledge persistence and orchestration.** Graph-backed state across agents and specialist workloads is far beyond anything in this package.
- **Momentum.** A large team, frequent releases and a much bigger community.

**Where sentinel-rt differs.**

- **Weight and prerequisites.** Decepticon needs Docker Compose and an LLM provider; `sentinel-rt` needs Python 3.10+ and nothing else, and no data leaves the machine unless you enable the LLM planner.
- **Failure modes of scope gates.** In December 2026 a public issue (#1446) reported that part of Decepticon's rules-of-engagement gate failed open when its scope file was missing or empty; maintainers fixed it within hours (PR #1458). The lesson applies to every agent, including this one: a scope gate is only as good as its empty-input behavior. `sentinel-rt` rejects missing/empty `targets` and missing `authorized_by` before any socket opens, matches exclusions first, and records every refusal; its scope engine has its own unit tests (`tests/test_scope.py`).
- **Proof style.** `sentinel-rt`'s receipts are one HTTP/TCP/TLS confirmation plus a SHA-256 manifest and a standalone verifier. Decepticon's evidence lives in its agent workspace and benchmark traces, not in a hash-sealed per-run bundle.

**Choose Decepticon when** you are running authorized red-team engagements and can give a multi-container LLM stack the supervision it needs. **Choose sentinel-rt when** you want a small, inspectable guardrail-first scanner you can read in an afternoon and run in CI tomorrow.

---

## nuclei

**What it is.** ProjectDiscovery's Go-based, template-driven scanner. YAML templates cover HTTP, DNS, TCP, SSL, headless, file, code and more; the community template library is enormous; it is fast, parallel, and widely used for both continuous attack-surface management and bug bounty triage.

**Where nuclei wins.**

- **Template coverage and speed.** Thousands of maintained templates, mature matchers/extractors, parallel execution, SARIF/JSONL output. `sentinel-rt` has eight plugins and thirteen paths.
- **Extensibility without code.** A YAML template adds a check; extending `sentinel-rt` means writing a Python plugin and its proof confirmation.
- **Ecosystem.** Integrations everywhere, large community, frequent template updates.

**Where sentinel-rt differs.**

- **No scope engine.** nuclei takes targets; it does not ship a fail-closed scope file with CIDR/exclusion logic, DNS-pinned authorization and a refusal audit trail.
- **No proof stage or manifest.** A nuclei finding is a template match at scan time; there is no fresh capture, no `evidence/F-###.json`, no `reproduced` flag and no `verify` command.
- **No planner or agent loop.** nuclei runs templates on targets; it does not decide what to do next from results. Its active templates can also be intrusive; `sentinel-rt` is deliberately non-destructive and its only POST is opt-in default-credential probing.
- **CVSS computation.** nuclei carries severity metadata from templates; it does not compute a CVSS v3.1 base score from a vector for each finding.

**Choose nuclei when** breadth matters and you can curate templates and target lists yourself. **Choose sentinel-rt when** you want a small, bounded, receipted baseline — or run both: nuclei for coverage, `sentinel-rt` for the auditable gate.

---

## OWASP ZAP baseline scan

**What it is.** The CI-oriented mode of OWASP ZAP (`zap-baseline.py`): a spider plus passive rules and a small set of non-attacking active checks, packaged as a Java application and a Docker image, producing HTML/JSON/Markdown/XML reports with per-alert risk and confidence.

**Where ZAP baseline wins.**

- **Rule depth for web apps.** Hundreds of passive checks, mature crawling, session and context support, an active community, and a long track record in CI pipelines.
- **Established reporting.** Familiar to AppSec teams and auditors.
- **Active community and plugins.** Extensible via ZAP add-ons and scripts.

**Where sentinel-rt differs.**

- **Not just web.** `sentinel-rt` also probes TCP ports, maps dangerous services, inspects TLS protocol versions and certificate expiry, and maps all of it through one scope engine.
- **Receipts.** ZAP alerts carry risk and confidence; they do not each get an evidence JSON re-confirmed on a fresh request, and there is no SHA-256 manifest over the whole run or offline verifier.
- **Scoring.** ZAP does not compute CVSS base scores from vectors; `sentinel-rt` does, for every finding.
- **Runtime.** Java + ZAP versus Python stdlib. `sentinel-rt` installs nowhere and runs in under a second on its lab.

**Choose ZAP baseline when** you need deep, established passive web coverage and are already in the ZAP ecosystem. **Choose sentinel-rt when** you want a lightweight, multi-protocol, scope-enforced, receipted gate; treat ZAP as complementary, not replaced.

---

## nikto

**What it is.** A long-standing open-source Perl web server scanner that checks for dangerous files/CGIs, outdated server versions and server misconfigurations using a large signature database, with CSV/HTML/XML/TXT output.

**Where nikto wins.**

- **Signature breadth on web servers.** Thousands of items in its database versus thirteen sensitive paths and six directories in `sentinel-rt`.
- **Track record.** Two decades of use and a familiar name in pen-test reports.

**Where sentinel-rt differs.**

- **Scope, planning and proof.** nikto takes a target host, not a fail-closed scope file; it has no planner loop, no per-finding fresh proof, no manifest, no offline verifier, and no CVSS v3.1 computation.
- **Noise level.** nikto is known for volume; `sentinel-rt` uses miss baselines and conservative conditions to keep findings defensible, and flags anything that fails proof instead of hiding it.
- **Network and TLS posture.** `sentinel-rt` adds TCP reachability, dangerous-port mapping, TLS 1.0/1.1 detection, certificate expiry tracking and an opt-in credential probe (with baseline and redaction).

**Choose nikto when** you want a classic, broad web-server signature sweep. **Choose sentinel-rt when** you need scoped, reproducible findings with evidence. Running nikto behind the same authorized engagement is reasonable; it is not a substitute for the scope and evidence guarantees here.

---

## Where sentinel-rt is honestly the weaker choice

- **Finding real exploitable vulnerabilities.** It does not test injection, XSS, SSRF, access control, business logic or anything requiring exploitation. ARTEX, Decepticon and nuclei templates go far beyond it.
- **Breadth of web signatures.** nikto and ZAP outclass it by orders of magnitude; nuclei's template library dwarfs its eight plugins.
- **Scale and parallelism.** Only recon fans out across endpoints (bounded by `max_threads`); fingerprint, checks and prove are sequential. nuclei is built for scale.
- **Autonomy.** The planner picks among stages that are already forced by the option list. It is a clean, auditable skeleton for agents, not a goal-driven hacker.
- **Identity and trust.** There is no signature on the manifest, no hosted service, no community, and no benchmark score. It is a new 0.1.0 project.
- **Language/platform coverage.** HTTP(S), TLS and TCP only. No SPA crawling, no auth flows, no cloud or AD checks.

Use `sentinel-rt` for what it is good at: a small, safe, scope-enforced, fully receipted first pass that a reviewer can trust because they can re-check every number and every file. Bring the bigger tools when the engagement calls for them.

---

## Sources

- ARTEX community repository and documentation: <https://github.com/BaaRai/ARTEX> (AGPL-3.0; community continuation of `Autumn-27/ARTEX`).
- XBOW, "Inside ARTEX: What 5,525 Commands Taught Us" (2026-12-22): <https://xbow.com/blog/inside-artex-5525-commands>.
- Decepticon repository and documentation: <https://github.com/BitterSecurity/Decepticon> (Apache-2.0), including the XBOW benchmark comparison in `docs/benchmark-comparison.md`.
- Decepticon issue #1446 and fix PR #1458 (December 2026), as reported in public coverage of the RoE gate fail-open bug.
- nuclei: <https://github.com/projectdiscovery/nuclei> and <https://docs.projectdiscovery.io>.
- OWASP ZAP baseline scan: <https://www.zaproxy.org/docs/docker/baseline-scan/> and <https://www.zaproxy.org/docs/alerts/>.
- nikto: <https://github.com/sullo/nikto> and <https://cirt.net/Nikto2>.
- `sentinel-rt` behavior in this document is taken from the code in this repository (`sentinel/`), not from marketing copy.

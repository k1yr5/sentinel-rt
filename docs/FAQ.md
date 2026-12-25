# FAQ

Twelve questions people actually ask before running `sentinel-rt`, answered against the code rather than the pitch.

---

### 1. Is sentinel-rt really autonomous? What does the "agent" decide on its own?

It runs a planning loop: after every stage it looks at the result, works out which stage is allowed next, asks a planner to choose, executes, and repeats until the report is written. The loop makes real branching decisions — no open ports after recon skips fingerprint, checks and prove; zero findings after checks skips prove — and the run finishes without a human in the middle.

What it does **not** do is choose targets, write payloads or invent new checks. At each step exactly one stage is legal, and the planner (rule-based by default, optionally an LLM) picks that stage and writes a reason. So "autonomous" describes the self-driving pipeline and the adaptive branches, not open-ended offensive reasoning. See [METHODOLOGY.md](METHODOLOGY.md#2-planning-rule-planner-vs-llm-planner).

### 2. Do I need an LLM or an API key?

No. The default `--planner rule` is deterministic, offline, and never opens a connection except to the targets in your scope. No API key, no telemetry, no package downloads at runtime (stdlib only).

If you want the optional LLM planner, run `sentinel run --scope ... --planner llm` with `SENTINEL_LLM_PROVIDER` set to `openai`, `anthropic` or `ollama` (plus model/key/base URL as needed; see the table in [METHODOLOGY.md](METHODOLOGY.md#22-llm-planner-optional---planner-llm)). The model receives a compact JSON brief (endpoint URLs, statuses, page titles, `Server` headers, finding titles) and returns JSON that must pick one allowed stage, a null-or-allowed focus target and a reason. Invalid output gets one repair attempt, then the rule planner takes over and the fallback is recorded in the report. `--dry-run` never contacts the model.

### 3. What stops it from scanning something out of scope because of a typo?

The scope file. Every DNS lookup, TCP connect, HTTP request, redirect hop (if enabled) and TLS handshake calls `Scope.check_host(host, port)` before a socket is opened. A target must match an allow rule by hostname or by resolved IP/CIDR, **every** resolved IP must be covered, and exclusions are checked first and always win. A hostname exclusion is also resolved so that excluding `localhost` blocks `127.0.0.1`. There is no implicit loopback access and no "scan everything" default; an empty `targets` list is a load error, and a missing `authorized_by` refuses the run before anything is created.

When something is refused it is not silently dropped: the refusal goes into `audit.jsonl` with `decision: "denied"`, appears in the report's "Scope enforcement & refused actions" table, and increments `requests_denied`. Use `--dry-run` to see exactly which endpoints your scope expands to, without any DNS or sockets. Full rules: [SCOPE_FILE.md](SCOPE_FILE.md).

### 4. Is it safe to run against staging or production, or can it break things?

The checks are non-destructive by construction: only `GET`, `HEAD` and `POST` are allowed; `POST` is used solely by `default-credentials`, which runs only when you pass `--creds`. There are no exploit payloads, no fuzzing, no brute force, no `PUT`/`DELETE`, no uploads and no data modification. A run is bounded by `rate_limit` (default 5 operations/second in a scope file, 25 in `sentinel scan`), `timeout`, `max_bytes`, `max_hosts`, a fixed path list and bounded redirects/TLS probes.

That said, "safe" is not "invisible": a rate of 5 requests/second will show up in access logs and may trip an alerting rule or WAF. For production, use a small explicit scope (`host:port` entries pin the port), a low `rate_limit` (1-2), and permission from whoever owns the system. The scope engine is an application-level guard, not a firewall; keep network egress controls as your outer boundary.

### 5. Why did the demo give 11 findings instead of 12 — or zero findings?

The demo gives **12 findings with `--creds admin:admin`** and **11 without it**. `default-credentials` is opt-in and skipped unless you supply at least one credential pair; skipped plugins are listed in `report.json` → `summary.plugins_skipped` so the gap is visible. The missing twelfth finding is the Critical `Default credentials accepted for user 'admin'` (F-012).

Zero findings usually means one of: (a) the target port in scope was closed, in which case recon finds no open ports and the planner correctly skips fingerprint, checks and prove (check `report.json` → `stages`); (b) the service is up but not HTTP/HTTPS, so web plugins are skipped while `exposed-dangerous-ports` still runs; (c) the lab or server is not actually running on the host:port in scope (`sentinel lab status`, `sentinel verify`); or (d) the target genuinely has all eight checks' conditions covered. Check `run.json` and the audit log for what was actually probed.

### 6. A finding says `reproduced: false`. Is it a false positive? What should I do?

Not necessarily. It means the check stage observed the condition, but the prove stage's fresh request or handshake did not confirm it. Common reasons: the response changed between the two requests (dynamic content, a deploy rolled out mid-run, a server restarted), a credential pair stopped being accepted, the port closed, or scope changed.

Open `evidence/F-###.json` and read `verification.detail` and `error`; they state exactly what the fresh observation showed (for example "Header 'x-frame-options' is now present; finding did not reproduce."). Treat the finding as unverified, not as clean and not as confirmed. Re-run the same scope; if it reproduces consistently, it is real; if it flips, investigate the instability. The report keeps the finding with `Reproduced: no` and prints a warning rather than dropping it.

### 7. Why is every missing header a separate finding, and why does an expired certificate score lower than a missing CSP header?

Separate findings because each header is a separate control with its own CVSS vector, its own remediation and its own proof re-check. One endpoint missing all six headers is six findings; five endpoints with the same gaps are thirty. That is completeness, not duplicate inflation — but it does mean totals are dominated by header hygiene, so read the severity buckets rather than the raw count.

The scores come from CVSS v3.1 base vectors, not from operational urgency. Missing `Content-Security-Policy` with `AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` computes to 6.1; an expired/near-expiry certificate with `AC:H`, `UI:R`, `C:L` computes to 3.1. The certificate finding is a factual observation ("this is what the server presents, expiring inside 30 days") whose theoretical impact is modest; whether an expiry is a page-the-CTO incident is your context, not something a base score can know. Wire `details.days_remaining` into alerting. All vectors and base scores are listed in [CHECK_REFERENCE.md](CHECK_REFERENCE.md).

### 8. Does `sentinel verify` prove a report wasn't tampered with?

It proves the run directory is internally consistent with `manifest.json`: every listed artifact exists with the recorded SHA-256 and byte size, every evidence file is covered, and no extra file was added. It does **not** prove authenticity: `manifest.json` is not signed and cannot include its own hash, so someone who can rewrite the whole folder can also rewrite the manifest.

To make tampering detectable, anchor `sha256(manifest.json)` somewhere the attacker does not control — a ticket, CI log, chat message or signed commit — and don't edit files inside a finished run directory (verify will fail by design). `sentinel verify` exits 0 on success and 1 on any issue, which also makes it a CI gate. Details: [METHODOLOGY.md](METHODOLOGY.md#4-the-evidence-chain-and-manifest-hashing).

### 9. What happens if the target redirects to another host or a cloud metadata address?

Shipped checks do not follow redirects at all: a 301/302 is recorded as the response for that URL (its status, headers and body), which usually means fewer findings rather than more. The requester has an opt-in redirect mode (`follow_redirects=True`, at most 3 hops) for library callers; each hop goes through the same scope check before connecting, so a redirect to an out-of-scope host, port or excluded IP is refused and logged as a denied HTTP event. Connections are pinned to the IP addresses that were authorized, with the original hostname kept for `Host` and TLS SNI, so a second DNS answer cannot redirect an already-approved request (DNS rebinding).

### 10. Can I add my own check plugin or a custom path list?

Yes for plugins, not yet via a CLI flag for wordlists. A plugin is a module in `sentinel/checks/` exposing a `PLUGIN = Plugin(id=..., name=..., description=..., run=..., requires_web=..., requires_creds=...)` object; `run(ctx)` receives a `CheckContext` (scope, requester, state, parsed credentials, fingerprinted `web_endpoints`, recon `host_records`) and returns findings built with `make_finding(...)` from `sentinel/findings.py`. Register it in `PLUGINS` in `sentinel/checks/__init__.py`; order determines finding-ID order.

Two things to keep in mind when extending: make every network call through `ctx.requester` (never raw sockets, or you bypass scope, rate limiting and the audit log), and give each finding a `proof` recipe. The prove stage supports confirmation kinds `header_absent`, `header_contains`, `path_accessible`, `body_contains`, `cors_wildcard_credentials`, `default_cred_success`, `tcp_open`, `tls_weak_protocols` and `tls_cert_expiry`; a brand-new confirmation rule needs a matching branch in `sentinel/stages/prove.py` and `confirm_http`/`confirm_tcp`/`confirm_tls`. The sensitive-path list lives in `sentinel/data/paths.json` (path, title, indicator, vector, rationale, description, remediation); editing that file changes `exposed-paths` directly. The larger lists under `extras/wordlists/` are reference material for manual use and are not read by the scanner.

### 11. Can it scan a CIDR range, multiple hosts or IPv6? And why doesn't `max_threads` make my run faster?

Yes to CIDR, multiple hosts and IPv6. `targets` takes any mix of hostnames, `host:port`, IPv4, bracketed `[IPv6]:port`, bare IPv6, CIDRs and `http(s)://` URLs; CIDRs expand to host addresses (network/broadcast skipped for normal IPv4 networks) and the expansion is capped by `max_hosts` (default 256) before any packet is sent. Ports come from the entry itself or the `ports` list.

`max_threads` (default 4, range 1-64) caps concurrent per-endpoint discovery in the recon stage when the scope has more than one endpoint; results are re-ordered to match the endpoint list, so output ordering stays deterministic. Fingerprint, checks and prove still run sequentially, so raising `max_threads` only helps recon on multi-host scopes. Overall throughput is governed by `rate_limit` (a shared, thread-safe token bucket: `capacity = max(1, rate)`, refill = `rate` per second): lower it for courtesy, raise it for lab runs. A `/24` (254 hosts) at the default 5 operations/second, with roughly two dozen requests per web endpoint before proof, is a multi-minute run by design.

### 12. It's a new 0.1.0 project with eight plugins. Why trust it, and what does it *not* test?

Trust it the way you trust any small tool: read it. The whole scanner is stdlib Python, the scope engine and requester have their own unit tests, the plugin list is printed by `sentinel checks`, and every claim a run makes is checkable: the finding includes its proof recipe, the evidence file holds the fresh request/response and its SHA-256, and `sentinel verify` re-hashes the whole run. If a finding looks wrong, you can read `evidence/F-###.json` and replay the request yourself in seconds.

What it does **not** test: injection (SQL, command, template), XSS, SSRF, request smuggling, access control/IDOR, authentication and session flaws beyond the opt-in default-credential probe, business logic, file uploads, deserialization, client-side issues, CSP quality, cookie flags, TLS cipher strength or chain trust, UDP services, anything requiring exploitation, and any sensitive path outside its thirteen-entry list. Eight plugins with zero findings is a clean baseline, not a clean bill of health. Use it as a fast, auditable first pass and bring heavier tools for depth. See [COMPARISON.md](COMPARISON.md) for where it is honestly the weaker choice.

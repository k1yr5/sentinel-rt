# Showcase

> **Autonomous pentest agent with receipts.** Watch it scope, plan, scan, prove and seal a run against a deliberately vulnerable localhost lab in under a minute — then take the same workflow to staging, to your TLS inventory, and to a retest after the fix.

Everything on this page runs on loopback against the lab bundled in `examples/lab/`. No external network traffic leaves your machine.

---

## 0. Before the clock starts

Requirements: Python 3.10 or newer. Nothing else — no pip dependencies, no Docker, no API key, no browser.

```bash
# from the repository root
python -m pip install -e .        # gives you the `sentinel` command
sentinel --version                # sentinel-rt 0.1.0
```

If you would rather not install anything, every command below also works as `python -m sentinel ...` from the repository root. Commands are shown for a POSIX shell; on Windows PowerShell the same commands work, use `$env:VAR` for environment variables and `Get-Content` instead of `cat`.

In a hurry and just want to see a finished run? A pre-generated 12-finding lab run is checked in at [`examples/demo-run/`](../examples/demo-run). Verify its receipts right now without starting anything:

```console
$ sentinel verify examples/demo-run
OK: 18 artifacts verified against examples/demo-run/manifest.json (run 20261225-042132-9d370b).
```

---

## 1. The 60-second localhost demo

### 0:00–0:08 — See what is registered

```console
$ sentinel checks
Registered check plugins (8):
ID                             Requires                   Name
------------------------------ -------------------------- ----------------------------------------
missing-headers                web endpoints              Missing security headers
  Checks HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy.
exposed-paths                  web endpoints              Exposed sensitive paths
  ...
```

Eight plugins, each with a plain-English scope line. Nothing hidden, nothing downloaded at runtime.

### 0:08–0:15 — Start the lab

```console
$ sentinel lab up
Lab started (pid 48212): http://127.0.0.1:8088
Deliberately vulnerable, bound to 127.0.0.1 only. Stop with: sentinel lab down
```

The lab is a single stdlib HTTP server that is misconfigured on purpose: missing security headers, exposed `/.git/config`, `/admin`, `/server-status`, a browsable `/uploads/` directory, CORS wildcard with credentials, a version banner (`SentinelLab/0.9.4`) and a login API that accepts `admin` / `admin`. Want TLS in the demo too? `sentinel lab down && sentinel lab up --tls-port 8443` adds an HTTPS listener with a bundled, self-signed, near-expiry certificate.

```console
$ sentinel lab status
Lab running (pid 48212): http://127.0.0.1:8088 | started 2026-12-25T03:42:55.110Z
```

### 0:15–0:28 — Run the agent

```console
$ sentinel run --scope examples/scope.json --creds admin:admin
Run 20261225-034255-65fa96 complete in 0.72s (planner: rule)
Scope: examples/scope.json | Authorized by: Sentinel-rt demo operator (local lab only)
Findings: 12 | Critical 1, High 1, Medium 7, Low 3, None 0
Evidence: 12/12 reproduced | Requests: 39 (0 refused by scope)

  [CRITICAL]  9.8  F-012  Default credentials accepted for user 'admin'
                      http://127.0.0.1:8088/api/login -> evidence/F-012.json
  [HIGH    ]  7.5  F-006  Exposed Git repository configuration
                      http://127.0.0.1:8088/.git/config -> evidence/F-006.json
  [MEDIUM  ]  6.5  F-007  Administrative interface publicly reachable
                      http://127.0.0.1:8088/admin -> evidence/F-007.json
  [MEDIUM  ]  6.1  F-001  Missing Content-Security-Policy header
                      http://127.0.0.1:8088/ -> evidence/F-001.json
  [MEDIUM  ]  6.1  F-011  CORS wildcard origin allowed together with credentials
                      http://127.0.0.1:8088/ -> evidence/F-011.json
  [MEDIUM  ]  5.3  F-008  Web server status page exposed
                      http://127.0.0.1:8088/server-status -> evidence/F-008.json
  [MEDIUM  ]  5.3  F-009  Directory listing enabled at /uploads/
                      http://127.0.0.1:8088/uploads/ -> evidence/F-009.json
  [MEDIUM  ]  5.3  F-010  Server header discloses version SentinelLab/0.9.4
                      http://127.0.0.1:8088/ -> evidence/F-010.json
  [MEDIUM  ]  4.3  F-002  Missing X-Frame-Options header
                      http://127.0.0.1:8088/ -> evidence/F-002.json
  [LOW     ]  3.1  F-003  Missing X-Content-Type-Options header
                      http://127.0.0.1:8088/ -> evidence/F-003.json
  [LOW     ]  3.1  F-004  Missing Referrer-Policy header
                      http://127.0.0.1:8088/ -> evidence/F-004.json
  [LOW     ]  3.1  F-005  Missing Permissions-Policy header
                      http://127.0.0.1:8088/ -> evidence/F-005.json

Report:   runs/20261225-034255-65fa96/report.md
JSON:     runs/20261225-034255-65fa96/report.json
Manifest: runs/20261225-034255-65fa96/manifest.json
Verify:   sentinel verify 20261225-034255-65fa96 --out runs
```

That output is from a real run (the run ID, wall-clock time and request count vary between runs). In under a second the rule planner chose `recon → fingerprint → checks → prove → report`, 39 network events went through the scope-enforced requester, and every one of the 12 findings was re-requested and reproduced.

> Omit `--creds admin:admin` to see 11 findings: the opt-in credential plugin is skipped and listed as skipped in the report. Pass `--creds` only with credentials you are authorized to try.

### 0:28–0:38 — Read the finding list

```console
$ sentinel show 20261225-034255-65fa96 --out runs
Run: 20261225-034255-65fa96 | Planner: rule | Finished: 2026-12-25T03:42:56.467Z
Scope: examples/scope.json | Authorized by: Sentinel-rt demo operator (local lab only)
Summary: 12 finding(s), risk Critical, max CVSS 9.8
Severity: Critical 1, High 1, Medium 7, Low 3, None 0
Evidence: 12/12 reproduced | Audit events: 39 (0 refused)

[CRITICAL]  9.8  F-012  Default credentials accepted for user 'admin'
  Plugin:   default-credentials
  Target:   http://127.0.0.1:8088/api/login
  CVSS:     CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
  Evidence: evidence/F-012.json (sha256 a46251fe4d19…, reproduced: True)
  Fix:      Force a password change on first login, remove default accounts, enforce strong password policy and rate limiting, and enable MFA for privileged users.
...
```

Or open `runs/<run-id>/report.md` for the full narrative: executive summary, scope and authorization, findings grouped by severity with remediation, planner decisions, stage timings, refused actions, the audit log table, and the evidence manifest.

### 0:38–0:50 — Inspect the evidence

```console
$ cat runs/20261225-034255-65fa96/evidence/F-010.json
{
  "schema": "sentinel-rt/evidence/v1",
  "finding_id": "F-010",
  "plugin": "banner-version-leak",
  "title": "Server header discloses version SentinelLab/0.9.4",
  "proof_type": "http",
  "request_line": "GET / HTTP/1.1",
  "response_status": 200,
  "body_sha256": "7169d12cb2fbb898d3e67b2bb1960beec08dd0a5b703c2f06613c005ddd77f2c",
  "body_bytes": 553,
  "reproduced": true,
  "verification": {
    "kind": "header_contains",
    "passed": true,
    "detail": "Header 'server' still contains '0.9.4' (values: ['SentinelLab/0.9.4'])."
  },
  "request": {"method": "GET", "url": "http://127.0.0.1:8088/", "resolved_ip": "127.0.0.1", ...},
  ...
}
```

Each evidence file is a JSON receipt for one finding: the exact request line and headers, the fresh response (status, headers, body preview, body SHA-256, byte count, truncation flag), when it was captured, which confirmation rule ran, and whether it passed. For the credential finding, the evidence shows `"password": "<redacted>"` — the real password is never written to disk.

### 0:50–0:60 — Verify the receipts

```console
$ sentinel verify 20261225-034255-65fa96 --out runs
OK: 18 artifacts verified against runs/20261225-034255-65fa96/manifest.json (run 20261225-034255-65fa96).
```

Eighteen artifacts — the report, JSON exports, audit logs, run metadata and twelve evidence files — were re-hashed from disk and matched `manifest.json`; no file was missing, changed or added. Want to see it fail? Tamper with a **copy**:

```console
$ cp -r runs/20261225-034255-65fa96 /tmp/sentinel-tamper
$ echo " " >> /tmp/sentinel-tamper/report.md
$ sentinel verify /tmp/sentinel-tamper
FAILED: 2 manifest issue(s) for /tmp/sentinel-tamper:
  - hash mismatch: report.md
  - size mismatch: report.md (manifest 24008, actual 24009)
```

The failure changes `report.md`'s hash, which also changes the manifest digest you would publish. Stop the lab with `sentinel lab down` when you are done.

**That is the whole pitch in one minute:** a scope file, eight safe checks, a planner loop that reacts to what it finds, fresh proof for every claim, SHA-256 receipts, and a one-command verifier.

---

## 2. Workflow A — Pre-deploy web check on staging

**Goal:** catch missing hardening and accidental exposures on a staging deployment before it is promoted, with a clean authorization record and an artifact you can attach to the release ticket.

**1. Write the scope file.**

```json
{
  "targets": ["https://staging.example.com"],
  "exclude": ["https://staging.example.com:8443"],
  "ports": [443, 8443],
  "rate_limit": 3,
  "timeout": 5,
  "authorized_by": "QA lead, release 2026.12 gate",
  "engagement": "Pre-deploy check, staging only"
}
```

Note that the entry is a URL, so the allow rule is pinned to `staging.example.com:443`. If you also want to cover the alternate HTTPS port, list it explicitly (or add `staging.example.com` and use `ports`). `authorized_by` is required — the run refuses to start without it.

**2. Review the plan without touching the network.**

```console
$ sentinel run --scope scope-staging.json --out runs/staging --dry-run
Dry run | planner: rule | scope: scope-staging.json
Authorized by: QA lead, release 2026.12 gate
Targets: https://staging.example.com
Exclusions: https://staging.example.com:8443
Endpoints planned: 1
Planned stages:
  1. recon: Resolve targets in scope, TCP connect scan configured ports, grab banners and reverse DNS.
  ...
Note: Dry run: no sockets were opened, no DNS lookups were made and no files were written.
```

If the target list or exclusions look wrong, fix them here — it costs nothing.

**3. Run it.**

```bash
sentinel run --scope scope-staging.json --out runs/staging --json > staging-summary.json
```

With the rule planner this is deterministic and offline. The run creates `runs/staging/<run-id>/` with the full evidence chain. For a normal staging check, `rate_limit: 3` keeps the request rate gentle: the default path list is 13 requests plus one baseline per endpoint, six directory requests, a handful of header/CORS/TLS operations, and one proof request per finding.

**4. Gate the deploy on the summary.**

```bash
python - <<'PY'
import json, sys
summary = json.load(open("staging-summary.json"))
sev = summary["by_severity"]
failed = (
    sev.get("critical", 0) > 0
    or sev.get("high", 0) > 0
    or summary.get("evidence_failures", 0) > 0
    or summary.get("requests_denied", 0) > 0
)
print(f"findings={summary['findings_count']} {sev} reproduced={summary['reproduced']}/{summary['findings_count']} refused={summary['requests_denied']}")
sys.exit(1 if failed else 0)
PY
sentinel verify "$(python -c "import json;print(json.load(open('staging-summary.json'))['run_id'])")" --out runs/staging
```

The gate fails on any Critical/High, on any finding that failed proof capture, and on any operation refused by scope (a refusal in a staging run usually means the scope file and the deployed DNS disagree — worth investigating before shipping). Adjust thresholds to your policy; Medium findings such as a missing CSP header are usually reported and triaged rather than blocking.

**5. Attach the receipts.** Upload `report.md` (or link the run directory) and paste the `sha256sum runs/staging/<run-id>/manifest.json` value into the release ticket. Anyone can re-run `sentinel verify` on the archived folder later.

**What this workflow does not cover:** authenticated areas, JavaScript-rendered pages, injection or access-control bugs, and any path outside the 13-entry wordlist. Pair it with your existing application security testing; use this as the fast, auditable pre-deploy hygiene gate.

---

## 3. Workflow B — TLS and certificate expiry audit

**Goal:** a repeatable inventory of which in-scope HTTPS endpoints still accept TLS 1.0/1.1, which certificates are expired or expire within 30 days, and what each endpoint actually negotiated.

**1. Scope only what you are authorized to handshake with.**

```json
{
  "targets": [
    "https://api.internal.example:443",
    "https://admin.internal.example:8443",
    "https://legacy.internal.example:443"
  ],
  "ports": [443],
  "rate_limit": 2,
  "timeout": 5,
  "authorized_by": "Platform security, quarterly TLS audit",
  "engagement": "TLS posture inventory Q4 2026"
}
```

URL entries keep each rule pinned to its host and port. For a wider inventory, list hostnames with `ports: [443, 8443]` and keep the scope as tight as your authorization allows; CIDR targets expand against `max_hosts` before any traffic.

**2. Try it locally first.** The bundled TLS lab gives you the same TLS findings without touching production. Start the lab with its TLS listener, then run the pre-made TLS scope [`examples/scope-tls.json`](../examples/scope-tls.json), which targets `https://127.0.0.1:8443` with `rate_limit: 25`:

```bash
sentinel lab down
sentinel lab up --tls-port 8443
sentinel run --scope examples/scope-tls.json --out runs/tls
```

```console
Run 20261225-034427-5e237e complete in 1.03s (planner: rule)
Scope: examples/scope-tls.json | Authorized by: Sentinel-rt demo operator (local lab only)
Findings: 13 | Critical 0, High 1, Medium 7, Low 5, None 0
Evidence: 13/13 reproduced | Requests: 39 (0 refused by scope)
...
  [LOW     ]  3.1  F-013  TLS certificate expires within 30 days
                      https://127.0.0.1:8443/ -> evidence/F-013.json
```

The certificate shipped in `examples/lab/certs/lab-cert.pem` is self-signed and expires on 2027-01-10, so the finding is `expires within 30 days` before that date and `TLS certificate has expired` after it. The same run also flags the missing `Strict-Transport-Security` header on the HTTPS endpoint (F-006, the sixth header finding that plain-HTTP runs never emit), plus the same lab misconfigurations as the HTTP demo — thirteen findings instead of twelve.

**3. Run the audit and extract the table.**

```bash
sentinel run --scope scope-tls.json --out runs/tls-audit
python - <<'PY'
import json, glob, os
run_dir = sorted(glob.glob("runs/tls-audit/*"))[-1]
report = json.load(open(os.path.join(run_dir, "report.json")))
rows = []
for f in report["findings"]:
    if f["plugin"] == "tls-posture":
        d = f["details"]
        rows.append((f["id"], f["severity"], f["cvss"]["base_score"], f["title"], d.get("not_after") or d.get("protocols_supported"), f["evidence"]["reproduced"]))
print(f"{'ID':<6} {'SEV':<8} {'CVSS':<5} {'TITLE':<52} {'NOTAFTER / PROTOCOLS':<34} REPRO")
for row in rows:
    print(f"{row[0]:<6} {row[1]:<8} {row[2]:<5} {row[3]:<52} {str(row[4]):<34} {row[5]}")
print(f"\nrun={report['run']['id']} verified_artifacts={len(json.load(open(os.path.join(run_dir, 'manifest.json')))['artifacts'])}")
PY
sentinel verify "$(ls runs/tls-audit | tail -n 1)" --out runs/tls-audit
```

What the two plugins report, and how to act on it:

- **`Legacy TLS protocol accepted: TLSv1.0, TLSv1.1`** (5.9 Medium) — at least one restricted handshake to the endpoint succeeded. `details.protocols` shows the full map for TLS 1.0–1.3, so you can see whether TLS 1.2/1.3 are offered as well. Fix at the terminator: raise the minimum version to TLS 1.2, remove legacy cipher suites, then re-run.
- **`TLS certificate expires within 30 days` / `TLS certificate has expired`** (3.1 Low) — `details` carries `not_after`, `days_remaining`, `subject`, `issuer`, `self_signed` and certificate `sha256`. Low CVSS reflects the limited confidentiality impact in the abstract; operationally an expiring certificate is urgent. Wire the `not_after`/`days_remaining` fields into your alerting rather than relying on the severity label.

**4. Schedule it.** Run the same scope weekly (cron, CI schedule or your orchestrator), keep each run directory, and alert when a `tls-posture` finding appears or when `days_remaining` crosses 30 or 7. Because every run is self-contained and verified, the audit history is a folder of verifiable snapshots.

**Limits to remember:** `tls-posture` judges protocol versions and certificate dates. It does not grade cipher suites, validate chains against a trust store, or flag hostname mismatches as findings (`self_signed` is recorded as context). It only inspects endpoints that completed a TLS handshake during fingerprinting and were discovered on open ports from your scope.

---

## 4. Workflow C — Agent-driven retest after a fix

**Goal:** after developers fix something, prove with a fresh, scoped, verified run that the finding is gone — and keep both receipts.

**1. Use the same scope file.** The retest should be the same boundary as the original run: same `targets`, same `exclude`, same `authorized_by`. Nothing about a fix should widen or narrow scope.

**2. Re-run into a new output directory.**

```bash
sentinel run --scope scope-staging.json --out runs/retest --json > retest-summary.json
```

A fresh run ID is allocated; nothing from the original run directory is modified.

**3. Diff the two runs by finding identity.** Finding IDs are sequential within a run, so compare on `(plugin, target, title)`, not on IDs. This small script reads two `findings.json` files and prints what was fixed, what remains, and what is new:

```python
# compare_runs.py — a snippet to copy into your own tooling; not shipped with the package
import json, sys

def load(path):
    data = json.load(open(path, encoding="utf-8"))["findings"]
    return {(f["plugin"], f["target"], f["title"]): f for f in data}

before, after = load(sys.argv[1]), load(sys.argv[2])
fixed = sorted(before.keys() - after.keys())
remaining = sorted(before.keys() & after.keys())
new = sorted(after.keys() - before.keys())

print(f"FIXED ({len(fixed)}):")
for plugin, target, title in fixed:
    print(f"  - [{before[(plugin, target, title)]['severity']}] {title}  ({target})")
print(f"REMAINING ({len(remaining)}):")
for plugin, target, title in remaining:
    print(f"  - [{after[(plugin, target, title)]['severity']}] {title}  ({target})")
print(f"NEW ({len(new)}):")
for plugin, target, title in new:
    print(f"  + [{after[(plugin, target, title)]['severity']}] {title}  ({target})")
```

```bash
python compare_runs.py runs/staging/<old-run-id>/findings.json runs/retest/<new-run-id>/findings.json
sentinel verify <new-run-id> --out runs/retest
```

**4. Interpret carefully.**

- **Fixed** — the finding key is absent from the new run. On the demo lab you can rehearse this: start `sentinel lab up`, take a baseline run, stop the lab, start a plain `python -m http.server 8088` (or fix a header in a proxy in front), re-run the same scope, and watch the lab findings disappear while generic header findings may remain. A finding is confirmed fixed when it is absent from the new run *and* the new run verifies.
- **Remaining** — still present after the fix. Check whether the fix actually deployed to the host this scope resolves to; `report.json` records the resolved IP and audit entries for each request.
- **New** — a regression or a side effect of the fix (for example, enabling HSTS on one path but adding a redirect that drops headers elsewhere).
- **`reproduced: false` in either run** — do not count that finding as fixed or confirmed; it means the check stage saw it and the proof stage did not. Re-run once before drawing a conclusion.

**5. Make it agent-driven.** Wire the three commands into the same loop your coding agent already runs after a change: run, diff, verify. The agent gets structured JSON (`--json` summaries, `findings.json`, `report.json`) plus an exit code from the gate script in Workflow A — no screenshots or log scraping needed. If you want the planner's decisions written by a model (for example, to generate step rationales for the retest ticket), add `--planner llm`; the schema-validated decisions, any fallbacks, and their errors are recorded in `planner_decisions` just like in a rule-planned run. The scope boundary and evidence chain are identical whichever planner you choose.

**6. Close the ticket with both receipts.** Link the original and retest run directories, the diff output, and the manifest SHA-256 of each run. A reviewer can re-run `sentinel verify` on both years later and see that neither folder was edited after the fact.

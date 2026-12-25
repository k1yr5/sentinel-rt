# Check reference

`sentinel-rt` ships eight check plugins, registered in a fixed order in `sentinel/checks/__init__.py`. This page documents every plugin, every finding type it can emit, the CVSS v3.1 base score computed from its vector, how to read the finding in the report, and how to fix it. `sentinel checks` (or `sentinel checks --json`) prints the same registry from the live code.

Check IDs are assigned `F-001`, `F-002`, … in registry/execution order, so the IDs below a plugin depend on which earlier plugins produced findings. Report order is by CVSS base score descending, then by ID. Scores shown are computed by `sentinel/cvss.py` from the listed vector; use `sentinel show <run>` or the finding's `cvss` block for the authoritative values of a specific run.

---

## 1. Registry at a glance

| # | Plugin ID | Requires | What it checks | Findings per target | Proof |
|---:|---|---|---|---|---|
| 1 | `missing-headers` | web endpoints | Six browser security headers on the fingerprinted response | Up to 6 per endpoint (HSTS on HTTPS only) | HTTP `header_absent` |
| 2 | `exposed-paths` | web endpoints | 13 sensitive paths (Git, env, admin, debug, API docs, config, backup) with soft-404 baseline | Up to 13 per endpoint | HTTP `path_accessible` |
| 3 | `directory-listing` | web endpoints | Browsable directory indexes on 6 common directories | Up to 6 per endpoint | HTTP `body_contains` |
| 4 | `banner-version-leak` | web endpoints | `Server` and `X-Powered-By` headers containing a version number | Up to 2 per endpoint | HTTP `header_contains` |
| 5 | `cors-wildcard-credentials` | web endpoints | `Access-Control-Allow-Origin: *` together with `Allow-Credentials: true` | 1 per endpoint | HTTP `cors_wildcard_credentials` |
| 6 | `tls-posture` | HTTPS endpoints | TLS 1.0/1.1 acceptance; certificate expired or expiring within 30 days | Up to 2 per HTTPS endpoint | TLS `tls_weak_protocols` / `tls_cert_expiry` |
| 7 | `default-credentials` | web endpoints + `--creds` | Operator-supplied credential pairs against the login API, with invalid-login baseline | Up to 1 per accepted pair per endpoint | HTTP `default_cred_success` |
| 8 | `exposed-dangerous-ports` | recon results | Open TCP ports that map to a curated list of 13 dangerous services | 1 per host + port | TCP `tcp_open` |

Plugins 1-7 are skipped when fingerprint found no web endpoints. Plugin 7 is also skipped unless at least one `--creds USER:PASS` pair is supplied. Skipped plugins appear in `report.json` → `summary.plugins_skipped` with a reason, so a clean web-less report cannot be mistaken for "all checks passed".

---

## 2. How to read any finding

Each finding in `report.md`, `report.json` and `findings.json` has the same shape:

| Field | How to read it |
|---|---|
| `id` | Stable identifier within the run (`F-###`), assigned in plugin order. Not a rank. |
| `plugin` | Registry ID from the table above. |
| `title` | Human summary, including concrete values such as the path, header or certificate date. |
| `severity`, `cvss.base_score`, `cvss.vector` | Computed from the CVSS v3.1 base vector; see [METHODOLOGY.md](METHODOLOGY.md#5-cvss-scoring-approach). |
| `target` | The exact URL or `host:port` the finding is about. |
| `description` | What was observed, with numbers from the response. |
| `rationale` | Why it matters. |
| `remediation` | What to change. |
| `details` | Plugin-specific structured facts (header name, baseline sizes, certificate fields, banner, …). |
| `proof` | The recipe prove re-executes: method, URL or host/port, headers, confirmation kind. |
| `evidence` | `path` (`evidence/F-###.json`), `sha256`, `bytes`, `reproduced`, `timestamp`, `proof_type`. |
| `discovered_at` | UTC timestamp of the check-stage observation. |

Read `reproduced` before acting. `true` means the proof stage observed the same condition on a fresh request or handshake. `false` means the finding was raised during checks but did not confirm afterwards; the evidence file's `verification.detail` explains what changed, and the finding should be treated as unverified until re-tested.

---

## 3. `missing-headers` — missing security headers

**What it tests.** The response captured during fingerprinting (one GET per web endpoint) is inspected for six response headers. A header counts as missing when it is absent or its value is blank after stripping. One finding is emitted per missing header per endpoint.

| Header | Finding title | CVSS vector | Base | Severity | Notes |
|---|---|---|---|---:|---|
| `Content-Security-Policy` | Missing Content-Security-Policy header | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N` | 6.1 | Medium | Scope-changed vector: injected script can affect other origins. |
| `X-Frame-Options` | Missing X-Frame-Options header | `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N` | 4.3 | Medium | Skipped when the CSP header contains `frame-ancestors`, because modern browsers are covered by the directive. |
| `X-Content-Type-Options` | Missing X-Content-Type-Options header | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N` | 3.1 | Low | Looks for `nosniff`. |
| `Referrer-Policy` | Missing Referrer-Policy header | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | 3.1 | Low | Any non-empty value satisfies it; the scanner does not grade the policy value. |
| `Permissions-Policy` | Missing Permissions-Policy header | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N` | 3.1 | Low | Any non-empty value satisfies it. |
| `Strict-Transport-Security` | Missing Strict-Transport-Security header | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` | 3.1 | Low | Only checked on `https` endpoints. Ignored on plain HTTP. |

**How to read the finding.** `target` is the fingerprinted probe URL; `details` has `header`, `scheme` and `observed_status`. Proof is a fresh GET to the same URL asserting the header is still absent or blank. Because the check runs on the single fingerprinted response, other pages on the same origin (for example an API JSON endpoint or a static asset route) may set stricter headers; the finding describes the entry URL only. Missing headers are hardening gaps, not proof of exploitability, and the scores reflect that.

**Remediation.**

- **CSP:** start with `Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'`, roll out in `Content-Security-Policy-Report-Only` first, then enforce.
- **X-Frame-Options:** `DENY` (or `SAMEORIGIN` where framing is required); prefer CSP `frame-ancestors` for modern browsers.
- **X-Content-Type-Options:** `nosniff` on every response, with accurate `Content-Type` headers.
- **Referrer-Policy:** `strict-origin-when-cross-origin` or `no-referrer`.
- **Permissions-Policy:** explicitly disable unused features, e.g. `camera=(), microphone=(), geolocation=()`.
- **HSTS:** `Strict-Transport-Security: max-age=31536000; includeSubDomains` on HTTPS responses; add `preload` only once every subdomain is HTTPS-ready.

---

## 4. `exposed-paths` — exposed sensitive paths

**What it tests.** Thirteen high-signal paths from `sentinel/data/paths.json`. For each web endpoint the plugin first requests a random miss path `/sentinel-rt-not-found-<12 hex>` to learn what the server returns for things that do not exist. Each candidate path is requested with GET and reported only when **all** of these hold:

1. the response status is 2xx;
2. the entry's content indicator (when defined) appears in the response body, case-insensitive;
3. the response is distinguishable from the miss baseline — not (same status and same body SHA-256) and not (same status and body length within ±16 bytes).

That baseline is what keeps a single-page app or custom 404 page from producing thirteen false "exposures".

| Path | Finding title | Indicator required | Vector | Base | Severity |
|---|---|---|---|---|---:|---|
| `/.git/config` | Exposed Git repository configuration | `[core]` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| `/.git/HEAD` | Exposed Git HEAD reference | `ref:` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/.env` | Exposed environment configuration file (.env) | `APP_ENV=` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| `/.svn/entries` | Exposed Subversion metadata | `dir` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/admin` | Administrative interface publicly reachable | `Admin Console` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` | 6.5 | Medium |
| `/server-status` | Web server status page exposed | `Apache Server Status` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/actuator/env` | Spring Boot Actuator environment endpoint exposed | `activeProfiles` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| `/debug` | Debug endpoint reachable | `Debug` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/phpinfo.php` | PHP information page exposed | `phpinfo()` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/swagger-ui.html` | API documentation console exposed | `Swagger UI` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/api-docs` | API specification exposed | `swagger` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | 5.3 | Medium |
| `/backup.zip` | Public backup archive | none (2xx and differs from miss baseline) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| `/config.json` | Public application configuration file | `"database"` | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |

**How to read the finding.** `target` is the full URL of the exposed path. `details` contains `path`, `status`, `body_length`, `body_sha256`, the baseline's `baseline_status`, `baseline_length`, `length_diff` and `indicator_matched`. Proof re-requests the URL and checks for 2xx plus the indicator (or, for entries without an indicator such as `/backup.zip`, 2xx and a response that still differs from the recorded baseline hash).

**Limits.** Only these 13 paths are tested; there is no recursion, no custom wordlist flag, and no probing of subdirectories. A 401/403 on `/admin` is not reported. A path that returns 2xx from a generic application shell without the expected indicator is not reported. The 7.5 scores assume the exposed file actually contains secrets; if a flagged file is a decoy or already public, lower the severity in your own risk register even though the finding score stands.

**Remediation.**

- Remove VCS metadata, `.env` files, archives and config files from the web root; block dot-files at the reverse proxy (`location ~ /\. { deny all; }`).
- Put admin, debug, status, phpinfo and Actuator endpoints behind authentication and network controls; disable unused Actuator endpoints (`management.endpoints.web.exposure.include=health`); never leave `phpinfo()` or server-status publicly readable.
- Restrict API documentation consoles in production (auth, IP allowlist or disable).
- Rotate any credentials that were ever present in an exposed file; deleting the file is not enough if it was reachable.

---

## 5. `directory-listing` — browsable directory indexes

**What it tests.** GET requests to six common directories: `/uploads/`, `/files/`, `/backup/`, `/static/`, `/images/`, `/logs/`. A response is flagged when it is 2xx and matches a directory-index marker: an HTML `<title>` beginning with "Index of", or the text "Parent Directory", "Directory Listing For" or "[To Parent Directory]" (case-insensitive).

**Finding.** Title: `Directory listing enabled at <path>`. Vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` → **5.3 Medium**. `target` is the directory URL; `details` has `path`, `status`, `body_length` and `matched_marker` (the normalised `<title>` text or the literal marker found). Proof re-requests the directory and requires 2xx with the marker still in the body.

**How to read it.** The finding means the index page itself is served; it does not enumerate the files behind the links. Confirm in the evidence `body_preview` which file names are listed (the lab lists `backup-2026-12-01.tar.gz`, `employees.csv`, `config.old`) and treat those as exposed assets when scoping follow-up.

**Remediation.** Disable auto-indexing (Apache `Options -Indexes`, nginx `autoindex off`, application servers: disable static directory browsing), place an index page in each served directory, and move uploads, backups and logs outside the web root or behind authentication.

---

## 6. `banner-version-leak` — server version disclosure

**What it tests.** The `Server` and `X-Powered-By` headers of the fingerprinted response. A finding is produced for each header whose value contains a dotted version token matching `\d+(?:\.\d+)+` (for example `0.9.4`). A banner without a version number is not reported.

**Finding.** Title: `<Header> header discloses version <full value>` (e.g. `Server header discloses version SentinelLab/0.9.4`). Vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` → **5.3 Medium**. `details` holds `header`, `header_value` and `version_token`. Proof re-requests the URL and requires the version token to still appear in that header.

**How to read it.** This is an information-disclosure/hygiene finding; the score reflects shortened reconnaissance, not a directly exploitable flaw. `X-Powered-By` often carries only a product name, so in practice most findings come from `Server`. Framework names in page bodies or cookies are not checked by this plugin.

**Remediation.** Genericise or remove the version from `Server` at the application or reverse proxy (`server_tokens off` in nginx; `ServerTokens Prod` in Apache; strip `X-Powered-By` in the runtime or proxy) and keep the underlying component patched; hiding the version is hygiene, not a substitute for patching.

---

## 7. `cors-wildcard-credentials` — CORS wildcard with credentials

**What it tests.** A GET to the fingerprinted probe URL with `Origin: https://sentinel-rt.invalid`. The finding fires only when the response contains `Access-Control-Allow-Origin: *` **and** `Access-Control-Allow-Credentials: true` (case-insensitive value match). It does not test origin reflection or other CORS variants.

**Finding.** Title: `CORS wildcard origin allowed together with credentials`. Vector `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N` → **6.1 Medium**. `details` records `origin_sent`, `response_status`, `access_control_allow_origin` and `access_control_allow_credentials`. Proof repeats the Origin-stamped request and requires both headers again.

**How to read it.** Compliant browsers ignore `Access-Control-Allow-Origin: *` for credentialed requests, so this is not automatically "any site can read authenticated data". It is still flagged because the combination is forbidden by the CORS specification and is honoured by some non-browser clients, legacy runtimes and permissive proxies, and because it advertises a broken cross-origin trust policy. The vector captures that ambiguity with `AC:H` and scope change. Confirm no reflected-origin endpoint exists elsewhere.

**Remediation.** Never combine `*` with `Allow-Credentials: true`. Echo only explicit allowlisted origins, add `Vary: Origin`, and omit credentials unless the use case requires them.

---

## 8. `tls-posture` — legacy TLS protocols and certificate expiry

**What it tests.** Only `https` endpoints whose TLS handshake succeeded during fingerprinting. Two independent finding types can be emitted per endpoint.

### 8.1 Legacy TLS protocol accepted

The scanner performs separate handshakes restricted to TLS 1.0, TLS 1.1, TLS 1.2 and TLS 1.3 against the authorized IP. If TLS 1.0 or TLS 1.1 completes, one combined finding lists every weak version accepted: `Legacy TLS protocol accepted: TLSv1.0, TLSv1.1`.

Vector `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` → **5.9 Medium**. `details` contains `protocols` (map for TLS 1.0-1.3), `protocols_supported` and `negotiated_version`. Proof runs a fresh TLS inspection and requires at least one of the previously weak versions to still be accepted.

### 8.2 Certificate expired or expiring soon

When the presented certificate's `notAfter` is less than 30 days away, including already expired:

- expired → title `TLS certificate has expired`, timing "expired N day(s) ago";
- not yet expired → title `TLS certificate expires within 30 days`, timing "expires in N day(s)".

Vector `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` → **3.1 Low**. `details` contains `subject`, `issuer`, `not_before`, `not_after`, `days_remaining`, `expired`, `self_signed` and the certificate `sha256`. Proof repeats the handshake and requires the certificate to still be expired or inside the 30-day window.

**How to read it.** These are observations of what the server presents; the scanner does not verify chains against a trust store, does not flag hostname mismatches, weak ciphers or self-signed certificates by themselves (self-signed is recorded in `details.self_signed`). A self-signed lab certificate that is also near expiry produces the expiry finding. TLS 1.2/1.3 support is recorded in `details.protocols` even when no finding is raised. `days_remaining` is computed at check time, so a certificate at 29.9 days can cross the threshold between runs.

**Remediation.** Require TLS 1.2 or 1.3 (disable TLS 1.0/1.1 cipher suites), enable HSTS once the modern configuration is verified, renew certificates before `notAfter`, and automate renewal and expiry alerting (ACME or internal CA).

---

## 9. `default-credentials` — opt-in default credential probe

**What it tests.** Nothing unless you pass one or more `--creds USER:PASS` pairs. With credentials supplied, the plugin posts JSON `{"username": ..., "password": ...}` to `<origin><--creds-endpoint>` (default `/api/login`) on each web origin. It first posts a random invalid username/password as a baseline. A credential pair is reported only when the response is 2xx **and** either the status differs from the invalid-login baseline, or the body differs from the baseline and contains a success marker (`"token"`, `"access_token"`, `"authenticated": true` / without space, `"session"`, `"role"`).

**Finding.** Title: `Default credentials accepted for user '<username>'`. Vector `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` → **9.8 Critical**. `details` has `endpoint`, `username`, `attempted_status`, `baseline_status`, `baseline_body_sha256`, `response_body_sha256`. Proof re-posts the same pair and requires 2xx plus a status change from baseline, or a changed body with a success marker. One finding is emitted per accepted pair per endpoint, so three accepted pairs produce three Critical findings.

**How to read it.** The finding proves the login endpoint accepted those exact credentials during this run. It does not test what the account can do, whether the token is valid elsewhere, or whether rate limiting exists. Passwords are never written to artifacts: the proof keeps the real body only in memory (`secret_body_obj`, stripped before serialization), the evidence `request_body` shows `"password": "<redacted>"`, and `request_body_sha256` is a hash of the bytes actually sent. Only test credentials you are authorized to use against the target. On the demo lab, `--creds admin:admin` finds the planted default credential; without `--creds`, the plugin is skipped and the demo run reports 11 findings instead of 12.

**Remediation.** Remove default accounts, force a password change on first login, enforce a strong password policy and rate limiting, and require MFA for privileged users.

---

## 10. `exposed-dangerous-ports` — dangerous open ports

**What it tests.** Open TCP ports recorded by recon (ports from the scope's `ports` list or explicit entry ports). It does not scan beyond the configured ports and does not speak any protocol beyond the TCP connect and banner read. Runs even when there are no web endpoints.

| Port | Service | Finding title | CVSS vector | Base | Severity |
|---:|---|---|---|---:|---|
| 21 | FTP | FTP service exposed (port 21) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| 23 | Telnet | Telnet service exposed (port 23) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critical |
| 445 | SMB | SMB file-sharing service exposed (port 445) | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 8.1 | High |
| 1433 | Microsoft SQL Server | Microsoft SQL Server exposed (port 1433) | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 8.1 | High |
| 2375 | Docker Engine API (unencrypted) | Docker Engine API exposed (port 2375) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critical |
| 3306 | MySQL | MySQL database exposed (port 3306) | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 8.1 | High |
| 3389 | RDP | Remote Desktop service exposed (port 3389) | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 8.1 | High |
| 5432 | PostgreSQL | PostgreSQL database exposed (port 5432) | `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H` | 8.1 | High |
| 5900 | VNC | VNC remote desktop exposed (port 5900) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| 6379 | Redis | Redis service exposed (port 6379) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critical |
| 9200 | Elasticsearch HTTP | Elasticsearch HTTP API exposed (port 9200) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critical |
| 11211 | Memcached | Memcached service exposed (port 11211) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` | 7.5 | High |
| 27017 | MongoDB | MongoDB database exposed (port 27017) | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8 | Critical |

Other open ports (including web ports such as 8088) are recorded in recon output and the audit log but do not produce a finding from this plugin. Deduplication is by `host:port`, so a host and its IP literal appear separately if both are in scope.

**How to read it.** `target` is `host:port`. `details` holds `port`, `service`, `banner`, `banner_sha256` and `resolved_ip`; the description quotes the first 120 banner characters or notes that no banner was sent. Proof is a fresh TCP connect (`tcp_open`); the resulting evidence records `response_status: "open"`, the resolved IP and any banner. **The finding is based on reachability only** — the service was not brute-forced, authenticated to, or exploited. A database port reachable solely from a trusted management network is still reported; adjust priority using your network context.

**Remediation.** Remove public reachability for the service: bind to loopback or a private interface, restrict with firewall/security-group rules or a VPN, require strong authentication, and patch. For Docker, never expose the daemon on TCP without TLS and authentication; for Redis/Memcached/Elasticsearch/MongoDB, enable authentication and network isolation.

---

## 11. What is deliberately not checked

No plugin tests injection (SQL, command, template, LDAP), cross-site scripting, SSRF, request smuggling, access control/IDOR, authentication/session flaws beyond the opt-in credential probe, business logic, file uploads, deserialization, client-side vulnerabilities, CSP quality, cookie flags, TLS cipher strength or certificate chain trust, UDP services, or anything requiring exploitation. A run with zero findings means those eight plugins saw nothing; it does not mean the target is secure. If you need broader coverage, run a dedicated scanner alongside `sentinel-rt` and keep this tool for the scope-enforced, receipted baseline it is designed to be.

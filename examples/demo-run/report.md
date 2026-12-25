# sentinel-rt Security Assessment Report

**Run:** `20261225-042132-9d370b`  
**Generated:** 2026-12-25T04:21:33.105Z  
**Planner:** `rule`  
**Tool:** sentinel-rt 0.1.0  
**Authorization:** Sentinel-rt demo operator (local lab only)

> Every finding below was re-requested by the `prove` stage. Evidence JSON files and this report are covered by the SHA-256 manifest; verify with `sentinel verify 20261225-042132-9d370b`.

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
- **Attack surface:** 1 resolved host(s), 1 open port(s), 1 web endpoint(s)
- **Audit:** 39 network events recorded, 0 refused by the scope engine

## Scope & authorization

- **Authorized by:** Sentinel-rt demo operator (local lab only)
- **Engagement:** Local deliberately-vulnerable lab - zero external traffic
- **Scope file:** `examples/scope.json`
- **Allowed targets:** `http://127.0.0.1:8088`
- **Exclusions:** none
- **Runtime limits:** ports `[8088]`, rate limit 25.0 req/s, max threads 4, timeout 5.0s, max response bytes 131072
- **Enforcement:** every DNS, TCP, HTTP and TLS operation passed through the scoped Requester. Hosts, resolved IPs and ports must be covered by an allow rule; exclusions always win; loopback is never implicitly allowed.

## Findings

### Critical (1)

#### F-012 · 9.8 Critical · Default credentials accepted for user 'admin'

- **Plugin:** `default-credentials`
- **Target:** `http://127.0.0.1:8088/api/login`
- **CVSS v3.1:** `9.8` (Critical) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **Proof request:** `POST http://127.0.0.1:8088/api/login`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-012.json`](evidence/F-012.json) — SHA-256 `02d5baba8a963bd55affeac001366a8f4ba7faa79c199fce6eae9ee93402f7f4`
- **Description:** The login API at http://127.0.0.1:8088/api/login accepted the supplied default credential pair for username 'admin' (HTTP 200), while an invalid-credential baseline returned HTTP 401. An unauthenticated attacker can obtain an authenticated session by trying well-known default passwords.
- **Why it matters:** Default or weak credentials provide immediate authenticated access and frequently lead to administrative control and data compromise. This check only runs when credentials are supplied on the command line.
- **Remediation:** Force a password change on first login, remove default accounts, enforce strong password policy and rate limiting, and enable MFA for privileged users.

### High (1)

#### F-006 · 7.5 High · Exposed Git repository configuration

- **Plugin:** `exposed-paths`
- **Target:** `http://127.0.0.1:8088/.git/config`
- **CVSS v3.1:** `7.5` (High) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/.git/config`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-006.json`](evidence/F-006.json) — SHA-256 `6862325af1ec665fb871e379c77bee11e1173f2bae0ad7e3b84a031509518c6e`
- **Description:** The application exposes /.git/config, the repository configuration file. This file commonly reveals remote URLs, branch configuration and sometimes embedded credentials. The endpoint answered HTTP 200 with 266 bytes (miss baseline: HTTP 404, 10 bytes).
- **Why it matters:** Source control metadata on a public web root allows source reconstruction and can expose secrets in git remote URLs or deployment notes.
- **Remediation:** Block access to .git/ at the reverse proxy or web server and deploy built artifacts rather than working copies. Rotate any secrets that may have been present in repository metadata.

### Medium (7)

#### F-007 · 6.5 Medium · Administrative interface publicly reachable

- **Plugin:** `exposed-paths`
- **Target:** `http://127.0.0.1:8088/admin`
- **CVSS v3.1:** `6.5` (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/admin`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-007.json`](evidence/F-007.json) — SHA-256 `5e873cd7b123f5d8ef8f4f93844404168c87f32962d04134beec1241535e0bed`
- **Description:** An administrative console is reachable without network-level restrictions. The page loads directly instead of redirecting to an authentication gateway. The endpoint answered HTTP 200 with 295 bytes (miss baseline: HTTP 404, 10 bytes).
- **Why it matters:** Exposed admin surfaces increase the attack surface for credential stuffing, default passwords and known application vulnerabilities.
- **Remediation:** Restrict /admin behind VPN, mTLS or IP allowlisting, enforce strong authentication and monitor login failures.

#### F-001 · 6.1 Medium · Missing Content-Security-Policy header

- **Plugin:** `missing-headers`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `6.1` (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-001.json`](evidence/F-001.json) — SHA-256 `624d211362e44b1ed1fa6fe63d1d5c76596631fa3517dc7d59aa90039c820d15`
- **Description:** The response does not send a Content-Security-Policy header. Without a CSP, the browser has no restriction on script sources, so injected markup is more likely to execute as script. (Response: http://127.0.0.1:8088/, HTTP 200)
- **Why it matters:** CSP is a defence-in-depth control that limits the impact of cross-site scripting, clickjacking and malicious third-party resources.
- **Remediation:** Send a restrictive Content-Security-Policy, for example "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'". Roll it out in report-only mode first, then enforce it.

#### F-011 · 6.1 Medium · CORS wildcard origin allowed together with credentials

- **Plugin:** `cors-wildcard-credentials`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `6.1` (Medium) — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-011.json`](evidence/F-011.json) — SHA-256 `e8ef237ee8cef27820bfeb57e4438544b23093dea8d0662dbb759799595e4ef4`
- **Description:** A request to http://127.0.0.1:8088/ with Origin: https://sentinel-rt.invalid returned Access-Control-Allow-Origin: * and Access-Control-Allow-Credentials: true. The CORS specification forbids this combination and compliant browsers ignore the wildcard for credentialed requests, but non-browser clients, legacy runtimes and permissive proxies may still honour it, and the configuration signals an unsafe cross-origin trust policy.
- **Why it matters:** Wildcard origins with credentials can let arbitrary websites or API clients read authenticated responses from the application if the browser/runtime fails to enforce the specification. It also widens exposure of any authentication tokens stored in cookies.
- **Remediation:** Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true. Echo only an explicit allowlist of trusted origins, add Vary: Origin, and omit credentials unless required.

#### F-008 · 5.3 Medium · Web server status page exposed

- **Plugin:** `exposed-paths`
- **Target:** `http://127.0.0.1:8088/server-status`
- **CVSS v3.1:** `5.3` (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/server-status`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-008.json`](evidence/F-008.json) — SHA-256 `b0e84ded7427d590b881f33e2035d53d8c333ef356b2397aec9bf9d37fa3e321`
- **Description:** The server status handler is publicly readable. It can disclose active requests, client addresses, internal URLs and worker state. The endpoint answered HTTP 200 with 309 bytes (miss baseline: HTTP 404, 10 bytes).
- **Why it matters:** Status pages help an attacker map internals and identify active administrative sessions.
- **Remediation:** Disable mod_status or restrict /server-status to localhost/administrators and require authentication.

#### F-009 · 5.3 Medium · Directory listing enabled at /uploads/

- **Plugin:** `directory-listing`
- **Target:** `http://127.0.0.1:8088/uploads/`
- **CVSS v3.1:** `5.3` (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/uploads/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-009.json`](evidence/F-009.json) — SHA-256 `f60e71ddf3860f44246839fc7d93c1850d7b2c37c0ef1d21d44d408de4a34cca`
- **Description:** The directory index at http://127.0.0.1:8088/uploads/ exposes a browsable file list (matched marker: 'index of /uploads/', HTTP 200). Files that were meant to be discovered only by direct link become enumerable.
- **Why it matters:** Directory indexes expose backups, uploads and stale files. Attackers use them to find credentials, customer data and additional attack surface.
- **Remediation:** Disable automatic directory indexes (Apache: Options -Indexes; nginx: autoindex off; application servers: disable static directory browsing) and place a default page in each directory.

#### F-010 · 5.3 Medium · Server header discloses version SentinelLab/0.9.4

- **Plugin:** `banner-version-leak`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `5.3` (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-010.json`](evidence/F-010.json) — SHA-256 `63d8c2fedb1736864f8a2c99437e7a19d51a949df075365af818903652b9f877`
- **Description:** The response from http://127.0.0.1:8088/ includes the Server header 'SentinelLab/0.9.4', revealing version 0.9.4. Exact version banners let an attacker map the service to known CVEs and default configurations without guessing.
- **Why it matters:** Version disclosure is not exploitable on its own, but it shortens reconnaissance and enables targeted exploit selection against this host.
- **Remediation:** Suppress or genericise the Server header at the application or reverse proxy (for example nginx server_tokens off, or remove X-Powered-By), and keep the underlying component patched.

#### F-002 · 4.3 Medium · Missing X-Frame-Options header

- **Plugin:** `missing-headers`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `4.3` (Medium) — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-002.json`](evidence/F-002.json) — SHA-256 `a92486aadc0210a87194a97e8a0913a86a533140e16b6bfcbd6e6784c17581db`
- **Description:** The response does not send X-Frame-Options (and no frame-ancestors CSP directive was present). The page may be embedded in an attacker-controlled frame. (Response: http://127.0.0.1:8088/, HTTP 200)
- **Why it matters:** Framing enables clickjacking: a victim can be tricked into clicking controls on the real application while believing they are on another page.
- **Remediation:** Send X-Frame-Options: DENY (or SAMEORIGIN where framing is required). Prefer the CSP frame-ancestors directive for modern browsers and keep X-Frame-Options as a fallback.

### Low (3)

#### F-003 · 3.1 Low · Missing X-Content-Type-Options header

- **Plugin:** `missing-headers`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `3.1` (Low) — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-003.json`](evidence/F-003.json) — SHA-256 `6387e76d3a57aadc800ac784ce10706bdc50631e2d049104a51461ba278af923`
- **Description:** The response does not send X-Content-Type-Options: nosniff. Browsers may MIME-sniff responses away from their declared Content-Type. (Response: http://127.0.0.1:8088/, HTTP 200)
- **Why it matters:** MIME sniffing can turn user-uploaded content, such as images or text, into executable HTML or script in some browser and proxy configurations.
- **Remediation:** Send X-Content-Type-Options: nosniff on every response and set accurate Content-Type headers.

#### F-004 · 3.1 Low · Missing Referrer-Policy header

- **Plugin:** `missing-headers`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `3.1` (Low) — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-004.json`](evidence/F-004.json) — SHA-256 `b7c605c1e2d604bcda6b3a512dcc990f51c705aba7ff720a46a6267d9b2a69fc`
- **Description:** The response does not define a Referrer-Policy. URLs containing tokens or sensitive path segments may leak in the Referer header to third-party sites. (Response: http://127.0.0.1:8088/, HTTP 200)
- **Why it matters:** Referrer leakage discloses internal URLs, query parameters and sometimes session identifiers to external origins and analytics providers.
- **Remediation:** Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer where outbound referrers are not needed).

#### F-005 · 3.1 Low · Missing Permissions-Policy header

- **Plugin:** `missing-headers`
- **Target:** `http://127.0.0.1:8088/`
- **CVSS v3.1:** `3.1` (Low) — `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`
- **Proof request:** `GET http://127.0.0.1:8088/`
- **Reproduced:** yes
- **Evidence:** [`evidence/F-005.json`](evidence/F-005.json) — SHA-256 `78bb656963540ac881610e674c92a8fcc123e0ee2d833106624f14009ef64a67`
- **Description:** The response does not send a Permissions-Policy header, so browser features such as camera, microphone and geolocation are not explicitly restricted for embedded content. (Response: http://127.0.0.1:8088/, HTTP 200)
- **Why it matters:** Without feature restrictions, injected or embedded content can request powerful browser capabilities more easily.
- **Remediation:** Send Permissions-Policy with explicit feature restrictions, e.g. camera=(), microphone=(), geolocation=().

## Planner decisions

| Step | Source | Stage | Focus target | Reason | Error / fallback |
|---:|---|---|---|---|---|
| 1 | `rule` | `recon` | — | Start with scoped DNS resolution and TCP connect discovery to establish the attack surface. | — |
| 2 | `rule` | `fingerprint` | — | 1 open port(s) found; fingerprint HTTP headers, titles, technology and TLS before running checks. | — |
| 3 | `rule` | `checks` | — | Fingerprinted 1 web endpoint(s) and 1 open port(s); run the plugin registry and dangerous-port mapping. | — |
| 4 | `rule` | `prove` | — | 12 finding(s) produced; re-request each finding and capture fresh evidence before reporting. | — |
| 5 | `rule` | `report` | — | All 12 finding(s) have fresh evidence; write the report and SHA-256 manifest. | — |

## Stage summary

| Stage | Time (ms) | Result |
|---|---:|---|
| `recon` | 273.2 | targets_in_scope=1; hosts_expanded=1; hosts_resolved=1; open_ports=1; open_endpoints=127.0.0.1:8088; refused=0; max_threads=4 |
| `fingerprint` | 1.6 | web_endpoints=1; https_endpoints=0; technologies=Server: SentinelLab/0.9.4, X-Powered-By: SentinelLab; non_http_open_ports=0 |
| `checks` | 28.6 | plugins_executed=missing-headers, exposed-paths, directory-listing, banner-version-leak, cors-wildcard-credentials, tls-posture, default-credentials, exposed-dangerous-ports; plugins_skipped=none; findings=12 |
| `prove` | 419.5 | requested=12; reproduced=12; failed=0 |
| `report` | 0.0 | findings=12; evidence_files=12; artifacts_hashed=18 |

## Scope enforcement & refused actions

No out-of-scope requests were attempted during this run.

## Audit log

<details><summary>All 39 network events (scope decision, status, bytes, timing)</summary>

| # | Timestamp | Kind | Decision | Operation | Status | Bytes | ms | Purpose | Error |
|---:|---|---|---|---|---|---:|---:|---|---|
| 1 | 2026-12-25T04:21:32.386Z | `dns` | allowed | DNS resolve 127.0.0.1:8088 | resolved | 0 | 3.5 | recon:dns | — |
| 2 | 2026-12-25T04:21:32.389Z | `reverse_dns` | allowed | reverse DNS 127.0.0.1 | resolved | 0 | 3.5 | recon:reverse-dns | — |
| 3 | 2026-12-25T04:21:32.655Z | `tcp` | allowed | TCP connect 127.0.0.1:8088 | open | 0 | 265.3 | recon:tcp | — |
| 4 | 2026-12-25T04:21:32.657Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 1.4 | fingerprint:http | — |
| 5 | 2026-12-25T04:21:32.658Z | `http` | allowed | GET http://127.0.0.1:8088/sentinel-rt-not-found-90a20e20a2be | 404 | 10 | 0.9 | check:exposed-paths:baseline | — |
| 6 | 2026-12-25T04:21:32.660Z | `http` | allowed | GET http://127.0.0.1:8088/.git/config | 200 | 266 | 1.2 | check:exposed-paths:/.git/config | — |
| 7 | 2026-12-25T04:21:32.663Z | `http` | allowed | GET http://127.0.0.1:8088/.git/HEAD | 404 | 10 | 2.8 | check:exposed-paths:/.git/HEAD | — |
| 8 | 2026-12-25T04:21:32.666Z | `http` | allowed | GET http://127.0.0.1:8088/.env | 404 | 10 | 3.0 | check:exposed-paths:/.env | — |
| 9 | 2026-12-25T04:21:32.668Z | `http` | allowed | GET http://127.0.0.1:8088/.svn/entries | 404 | 10 | 1.3 | check:exposed-paths:/.svn/entries | — |
| 10 | 2026-12-25T04:21:32.669Z | `http` | allowed | GET http://127.0.0.1:8088/admin | 200 | 295 | 1.2 | check:exposed-paths:/admin | — |
| 11 | 2026-12-25T04:21:32.670Z | `http` | allowed | GET http://127.0.0.1:8088/server-status | 200 | 309 | 1.2 | check:exposed-paths:/server-status | — |
| 12 | 2026-12-25T04:21:32.672Z | `http` | allowed | GET http://127.0.0.1:8088/actuator/env | 404 | 10 | 1.1 | check:exposed-paths:/actuator/env | — |
| 13 | 2026-12-25T04:21:32.673Z | `http` | allowed | GET http://127.0.0.1:8088/debug | 404 | 10 | 0.9 | check:exposed-paths:/debug | — |
| 14 | 2026-12-25T04:21:32.674Z | `http` | allowed | GET http://127.0.0.1:8088/phpinfo.php | 404 | 10 | 0.8 | check:exposed-paths:/phpinfo.php | — |
| 15 | 2026-12-25T04:21:32.675Z | `http` | allowed | GET http://127.0.0.1:8088/swagger-ui.html | 404 | 10 | 0.8 | check:exposed-paths:/swagger-ui.html | — |
| 16 | 2026-12-25T04:21:32.676Z | `http` | allowed | GET http://127.0.0.1:8088/api-docs | 404 | 10 | 0.8 | check:exposed-paths:/api-docs | — |
| 17 | 2026-12-25T04:21:32.677Z | `http` | allowed | GET http://127.0.0.1:8088/backup.zip | 404 | 10 | 0.9 | check:exposed-paths:/backup.zip | — |
| 18 | 2026-12-25T04:21:32.678Z | `http` | allowed | GET http://127.0.0.1:8088/config.json | 404 | 10 | 0.9 | check:exposed-paths:/config.json | — |
| 19 | 2026-12-25T04:21:32.679Z | `http` | allowed | GET http://127.0.0.1:8088/uploads/ | 200 | 453 | 0.8 | check:directory-listing:/uploads/ | — |
| 20 | 2026-12-25T04:21:32.679Z | `http` | allowed | GET http://127.0.0.1:8088/files/ | 404 | 10 | 0.7 | check:directory-listing:/files/ | — |
| 21 | 2026-12-25T04:21:32.680Z | `http` | allowed | GET http://127.0.0.1:8088/backup/ | 404 | 10 | 0.8 | check:directory-listing:/backup/ | — |
| 22 | 2026-12-25T04:21:32.681Z | `http` | allowed | GET http://127.0.0.1:8088/static/ | 404 | 10 | 0.8 | check:directory-listing:/static/ | — |
| 23 | 2026-12-25T04:21:32.682Z | `http` | allowed | GET http://127.0.0.1:8088/images/ | 404 | 10 | 0.9 | check:directory-listing:/images/ | — |
| 24 | 2026-12-25T04:21:32.683Z | `http` | allowed | GET http://127.0.0.1:8088/logs/ | 404 | 10 | 0.8 | check:directory-listing:/logs/ | — |
| 25 | 2026-12-25T04:21:32.684Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 0.7 | check:cors-wildcard-credentials | — |
| 26 | 2026-12-25T04:21:32.685Z | `http` | allowed | POST http://127.0.0.1:8088/api/login | 401 | 53 | 0.8 | check:default-credentials:baseline | — |
| 27 | 2026-12-25T04:21:32.686Z | `http` | allowed | POST http://127.0.0.1:8088/api/login | 200 | 62 | 0.9 | check:default-credentials | — |
| 28 | 2026-12-25T04:21:32.687Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 0.9 | prove:F-001 | — |
| 29 | 2026-12-25T04:21:32.700Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 1.4 | prove:F-002 | — |
| 30 | 2026-12-25T04:21:32.730Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 1.2 | prove:F-003 | — |
| 31 | 2026-12-25T04:21:32.769Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 1.2 | prove:F-004 | — |
| 32 | 2026-12-25T04:21:32.806Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 1.3 | prove:F-005 | — |
| 33 | 2026-12-25T04:21:32.849Z | `http` | allowed | GET http://127.0.0.1:8088/.git/config | 200 | 266 | 1.5 | prove:F-006 | — |
| 34 | 2026-12-25T04:21:32.884Z | `http` | allowed | GET http://127.0.0.1:8088/admin | 200 | 295 | 1.2 | prove:F-007 | — |
| 35 | 2026-12-25T04:21:32.928Z | `http` | allowed | GET http://127.0.0.1:8088/server-status | 200 | 309 | 1.1 | prove:F-008 | — |
| 36 | 2026-12-25T04:21:32.971Z | `http` | allowed | GET http://127.0.0.1:8088/uploads/ | 200 | 453 | 1.7 | prove:F-009 | — |
| 37 | 2026-12-25T04:21:33.017Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 2.2 | prove:F-010 | — |
| 38 | 2026-12-25T04:21:33.059Z | `http` | allowed | GET http://127.0.0.1:8088/ | 200 | 553 | 1.2 | prove:F-011 | — |
| 39 | 2026-12-25T04:21:33.093Z | `http` | allowed | POST http://127.0.0.1:8088/api/login | 200 | 62 | 1.6 | prove:F-012 | — |

</details>

## Evidence manifest

`manifest.json` is a `sentinel-rt/manifest/v1` document hashing every file in this run directory except itself. Verify with `sentinel verify 20261225-042132-9d370b` (or pass the directory path).

| Finding | Evidence file | SHA-256 | Reproduced |
|---|---|---|---|
| F-012 | [`evidence/F-012.json`](evidence/F-012.json) | `02d5baba8a963bd55affeac001366a8f4ba7faa79c199fce6eae9ee93402f7f4` | yes |
| F-006 | [`evidence/F-006.json`](evidence/F-006.json) | `6862325af1ec665fb871e379c77bee11e1173f2bae0ad7e3b84a031509518c6e` | yes |
| F-007 | [`evidence/F-007.json`](evidence/F-007.json) | `5e873cd7b123f5d8ef8f4f93844404168c87f32962d04134beec1241535e0bed` | yes |
| F-001 | [`evidence/F-001.json`](evidence/F-001.json) | `624d211362e44b1ed1fa6fe63d1d5c76596631fa3517dc7d59aa90039c820d15` | yes |
| F-011 | [`evidence/F-011.json`](evidence/F-011.json) | `e8ef237ee8cef27820bfeb57e4438544b23093dea8d0662dbb759799595e4ef4` | yes |
| F-008 | [`evidence/F-008.json`](evidence/F-008.json) | `b0e84ded7427d590b881f33e2035d53d8c333ef356b2397aec9bf9d37fa3e321` | yes |
| F-009 | [`evidence/F-009.json`](evidence/F-009.json) | `f60e71ddf3860f44246839fc7d93c1850d7b2c37c0ef1d21d44d408de4a34cca` | yes |
| F-010 | [`evidence/F-010.json`](evidence/F-010.json) | `63d8c2fedb1736864f8a2c99437e7a19d51a949df075365af818903652b9f877` | yes |
| F-002 | [`evidence/F-002.json`](evidence/F-002.json) | `a92486aadc0210a87194a97e8a0913a86a533140e16b6bfcbd6e6784c17581db` | yes |
| F-003 | [`evidence/F-003.json`](evidence/F-003.json) | `6387e76d3a57aadc800ac784ce10706bdc50631e2d049104a51461ba278af923` | yes |
| F-004 | [`evidence/F-004.json`](evidence/F-004.json) | `b7c605c1e2d604bcda6b3a512dcc990f51c705aba7ff720a46a6267d9b2a69fc` | yes |
| F-005 | [`evidence/F-005.json`](evidence/F-005.json) | `78bb656963540ac881610e674c92a8fcc123e0ee2d833106624f14009ef64a67` | yes |

## Methodology & limitations

- Safe, non-destructive checks only: no exploitation, payload fuzzing or password brute force.
- Default credential API probing executes only when credentials are supplied with --creds.
- Open-port findings prove TCP reachability; they do not prove service authentication state.
- TLS findings use a protocol-level proof (fresh handshake and certificate metadata) instead of an HTTP request.
- CVSS scores are computed from each finding's CVSS v3.1 base vector.

---
Generated by sentinel-rt 0.1.0 — autonomous pentest agent with receipts.

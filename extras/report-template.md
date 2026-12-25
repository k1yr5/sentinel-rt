# Sentinel-RT Assessment Report — Northwind Training Range

> **Reference skeleton — not a live client deliverable.**
> This file shows the structure, section order, and evidence format that sentinel-rt reports
> are expected to follow. All engagement data below (the Northwind Training Range, the
> RFC 5737 documentation addresses `192.0.2.0/24`, timestamps, hashes, and artifact paths) is
> illustrative example content. Use it as a reference when reviewing sentinel-rt output:
> Appendix F maps each section here to the corresponding heading in the generated
> `report.md`, and notes which sections are added by the assessor around the raw output.

| | |
|---|---|
| **Engagement ID** | `SRT-2026-014` |
| **Report ID** | `SRT-2026-014-RPT-001` |
| **Client** | Northwind Labs — Security Training Range (authorized internal lab) |
| **Assessor** | Sentinel-RT v0.1.0 (autonomous assessment), reviewed by J. Okafor, Senior Security Consultant |
| **Target environment** | Web application and supporting services on `192.0.2.10`, `192.0.2.11`, `192.0.2.12` |
| **Engagement window** | 2026-12-18 20:00 UTC — 2026-12-19 02:00 UTC |
| **Report generated** | 2026-12-19T09:30:00Z |
| **Report version** | 1.0 (final) |
| **Classification** | Confidential — Client and Assessor only |
| **Tool** | `sentinel-rt` 0.1.0, Python 3.12 (standard library only) |
| **Scope file** | `scope-northwind-lab.yaml` — SHA-256 `e7fef02c69dae4c4d61ef6ad70ca0eba3318ddb45f9090555676680487932c22` |
| **Planner** | Offline rule planner (`rule`); optional LLM planner disabled |
| **Report format** | Markdown (this document) + JSON twin (`report.json`, SHA-256 `88aa2cb54067cf7800f72baf8b20cef7e19ab70619df8083bd1be11f7251eeba`) |

**How to read the severity column**

| Severity | CVSS v3.1 base score | Meaning for this engagement |
|---|---|---|
| Critical | 9.0 – 10.0 | Immediate exploitation likely; act before the assessment closes |
| High | 7.0 – 8.9 | Serious exposure of data or access; fix within days |
| Medium | 4.0 – 6.9 | Meaningful weakness that assists an attacker; fix within the current cycle |
| Low | 0.1 – 3.9 | Limited direct impact; harden as part of routine work |
| Info | 0.0 | Observation with no direct security impact; track for context |

---

## 1. Scope

### 1.1 In-scope assets

| Asset | Base URL / endpoint | Allowed ports | Notes |
|---|---|---|---|
| `192.0.2.10` | `http://192.0.2.10:8080` | 8080/tcp | Customer portal (Apache/PHP front end); anonymous, unauthenticated testing only |
| `192.0.2.11` | `http://192.0.2.11:8080` | 8080/tcp | API gateway (Spring Boot); anonymous, unauthenticated testing only |
| `192.0.2.12` | `192.0.2.12` | 6379/tcp, 8080/tcp, 9000/tcp | Supporting services host; credential checks limited to a single default-credential attempt per service |

### 1.2 Out of scope

| Target | Reason |
|---|---|
| `198.51.100.0/24` (partner range) | Owned by a third party; no authorization on file |
| `sso.northwind.example` (external identity provider) | Third-party SaaS; excluded by client instruction |
| `192.0.2.12` ports other than 6379, 8080, 9000 | Ports excluded by the scope file |
| Denial-of-service, load, stress, or brute-force testing | Prohibited by the rules of engagement |
| Social engineering, physical access, phishing | Prohibited by the rules of engagement |

### 1.3 Authorization and rules of engagement

- Written authorization held: signed Rules of Engagement and Testing Authorization, `NWL-ROE-2026-07`, dated 2026-12-15.
- Testing window: 2026-12-18 20:00 UTC to 2026-12-19 02:00 UTC.
- Allowed request profile: read-only web requests (`GET`, `HEAD`) plus read-only service banners; no state-changing requests, no file uploads, no destructive payloads, no credential brute force.
- Emergency contact and stop conditions are recorded in the signed RoE.

### 1.4 Scope enforcement summary

| Metric | Count | Notes |
|---|---:|---|
| Scope allow rules loaded | 3 | One per asset, with per-host port lists |
| Explicit deny rules loaded | 2 | Partner range and external SSO host |
| Requests issued inside scope | 1,284 | All recorded in the audit log and evidence manifest |
| Requests blocked by scope guard | 4 | 3 redirects to the external SSO host, 1 port probe to a disallowed port; see Appendix B |
| Scope guard errors / parser failures | 0 | — |

> The scope guard is a guardrail, not a substitute for written authorization. See
> `SECURITY.md` for the assumptions and limits of scope enforcement.

---

## 2. Executive Summary

**Overall risk rating: HIGH.** One Critical and two High findings allow an unauthenticated
attacker on the assessment network to read application secrets and gain control of a data
store; combined, they would permit full compromise of the customer portal's data and possibly
the supporting host.

The assessment covered three in-scope hosts using the bundled read-only check set in offline
rule-planner mode. Of 1,284 requests, four were stopped by the scope guard and none failed at
the transport layer. Eight findings were confirmed with reproducible evidence: **1 Critical,
2 High, 3 Medium, 1 Low, and 1 Informational**.

The two highest-impact issues share a root cause: development artefacts and default service
exposure were never separated from the production network. The customer portal serves its
`.env` file and `.git/config` verbatim, disclosing an application key and database
credentials. The API gateway exposes Spring Boot Actuator environment data and permits a
`HEAD` request on the heap dump. On the supporting host, a Redis instance accepts
unauthenticated commands. Separately, API documentation, server-status output, and a backup
directory listing give an attacker a ready-made map of the estate.

| Findings by severity | Count | Share |
|---|---:|---:|
| Critical | 1 | 13% |
| High | 2 | 25% |
| Medium | 3 | 38% |
| Low | 1 | 13% |
| Info | 1 | 13% |
| **Total** | **8** | **100%** |

| Engagement metrics | Value |
|---|---:|
| Assets in scope | 3 |
| Base URLs / service endpoints tested | 3 |
| Requests issued (in scope) | 1,284 |
| Requests blocked by scope guard | 4 |
| Check plugins executed | 8 |
| Unique wordlist paths probed | 402 |
| Evidence artifacts captured | 38 |
| Findings confirmed | 8 |

### 2.1 Top priorities

1. **Rotate everything the `.env` file exposed** — application key, database password, and any
   downstream credentials — then remove `.env` and `.git/` from the web root
   (**SRT-2026-014-002**, High).
2. **Require authentication on Redis, or bind it to localhost** — unauthenticated Redis is
   effectively host- or data-level compromise (**SRT-2026-014-001**, Critical).
3. **Disable or authenticate Actuator endpoints** and remove heap-dump capacity from the
   externally reachable management surface (**SRT-2026-014-003**, High).
4. **Remove API documentation, `server-status`, and directory listings** from the
   unauthenticated surface (**SRT-2026-014-004** through **006**, Medium).
5. Harden response headers, version banners, and `robots.txt` as routine hygiene
   (**SRT-2026-014-007**, **008**).

### 2.2 What was not tested

Authentication-required functionality beyond a single default-credential attempt per service,
write operations, business-logic abuse, client-side application code, and anything listed as
out of scope in section 1.2. Findings are limited to what the evidence in section 4 and the
audit log in Appendix A supports.

---

## 3. Methodology

| Phase | What sentinel-rt did in this engagement | Output |
|---|---|---|
| 1. Scope load & validation | Parsed `scope-northwind-lab.yaml`, resolved 3 allow rules and 2 deny rules, verified the allowlist has no wildcard hostnames, recorded the scope file hash | Scope section, audit rows A-001 to A-002 |
| 2. Planning | Rule planner (`rule`) ranked the check set from fingerprint signals and the bundled wordlists; no network egress to any LLM provider | Planner trace, Appendix D |
| 3. Recon | Probed well-known discovery paths (`/robots.txt`, `/sitemap.xml`), fetched each base URL once, and performed a bounded port triage restricted to the ports allowed per host | Asset inventory, audit rows A-003 to A-007 |
| 4. Fingerprinting | Collected response headers and default pages to identify Apache HTTP Server 2.4.54 on `192.0.2.10:8080` and Spring Boot on `192.0.2.11:8080` | Planner inputs |
| 5. Safe checks | Ran 8 read-only check plugins across 402 wordlist paths plus service banner checks; only `GET`, `HEAD`, and read-only service commands were permitted | Findings SRT-2026-014-001 to 008 |
| 6. Evidence capture | Stored request metadata, timestamp, status, length, SHA-256 of the raw response body, and a redacted artifact for every positive result | 38 artifacts, manifest SHA-256 `1771ffe0b12251d008ad601ed14be306d40f30159eb73fbfa9c5e37a0adfe944` |
| 7. Scoring & reporting | Computed CVSS v3.1 base scores from per-check vectors, grouped findings by severity, rendered Markdown and JSON from the same evidence store | This report and `report.json` |

**Planner notes.** The offline rule planner is deterministic: identical scope, fingerprint,
and wordlist inputs produce the same plan. The optional LLM planner was not configured for
this engagement; no request or response data left the assessment host.

**Safe-check policy.** Checks never send state-changing methods, never submit forms, never
attempt credential brute force, and never download whole artifacts from bulk endpoints
(`/actuator/heapdump` was verified with `HEAD` only). A finding is reported only when a
reproducible, read-only request supports it.

---

## 4. Findings

### 4.1 Findings summary

| ID | Title | Severity | CVSS v3.1 | Affected asset | Check | Status |
|---|---|---|---|---|---:|---|
| [SRT-2026-014-001](#srt-2026-014-001--unauthenticated-redis-service-accepts-arbitrary-commands) | Unauthenticated Redis service accepts arbitrary commands | **Critical** | 9.8 | `192.0.2.12:6379` | `service-auth` | Open |
| [SRT-2026-014-002](#srt-2026-014-002--exposed-env-file-discloses-application-secrets) | Exposed `.env` file discloses application secrets | **High** | 7.5 | `http://192.0.2.10:8080/.env` | `exposed-files` | Open |
| [SRT-2026-014-003](#srt-2026-014-003--spring-boot-actuator-env-and-heapdump-exposed) | Spring Boot Actuator env and heapdump exposed | **High** | 7.5 | `http://192.0.2.11:8080/actuator/env` | `spring-actuator` | Open |
| [SRT-2026-014-004](#srt-2026-014-004--api-documentation-publicly-accessible) | API documentation publicly accessible | Medium | 5.3 | `http://192.0.2.11:8080/swagger-ui/index.html` | `api-docs` | Open |
| [SRT-2026-014-005](#srt-2026-014-005--apache-server-status-publicly-accessible) | Apache `server-status` publicly accessible | Medium | 5.3 | `http://192.0.2.10:8080/server-status` | `apache-status` | Open |
| [SRT-2026-014-006](#srt-2026-014-006--directory-listing-enabled-on-backup) | Directory listing enabled on `/backup/` | Medium | 5.3 | `http://192.0.2.10:8080/backup/` | `directory-listing` | Open |
| [SRT-2026-014-007](#srt-2026-014-007--web-server-discloses-version-and-omits-baseline-security-headers) | Web server discloses version and omits baseline security headers | Low | 3.1 | `http://192.0.2.10:8080/` | `header-hygiene` | Open |
| [SRT-2026-014-008](#srt-2026-014-008--robotstxt-advertises-administrative-paths) | `robots.txt` advertises administrative paths | Info | 0.0 | `http://192.0.2.10:8080/robots.txt` | `crawler-files` | Open |

### 4.2 Risk matrix

| Likelihood ↓ / Impact → | Low | Medium | High |
|---|---|---|---|
| **High** | 007 (Low) | 004, 005, 006 (Medium) | 001 (Critical), 002, 003 (High) |
| **Medium** | 008 (Info) | — | — |
| **Low** | — | — | — |

### 4.3 Critical

#### SRT-2026-014-001 — Unauthenticated Redis service accepts arbitrary commands

| Field | Value |
|---|---|
| Severity | **Critical** |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` — **9.8** |
| CWE | CWE-306 Missing Authentication for Critical Function; CWE-668 Exposure of Resource to Wrong Sphere |
| Affected asset | `192.0.2.12:6379/tcp` |
| Check | `service-auth` (service banner and single read-only command; no configuration changes) |
| Status | Open |
| First seen | 2026-12-18T21:15:20Z |
| Evidence | 2 exchanges · `evidence/SRT-2026-014/001/` |

**Description.** The Redis data store on `192.0.2.12` is reachable from the assessment
network and accepts commands without any authentication. The check sent a single read-only
`PING` command and received `+PONG`; a read-only `INFO server` command disclosed the exact
Redis version. No keys were read, written, or deleted during testing.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T21:15:20Z | TCP connect `192.0.2.12:6379`, send `PING\r\n` | `b898f82fc0fe6eb9aea3d871de9ad3cf9d03a96fb78773ad19f2884ec8f511c0` | `+PONG` · 7 B | `evidence/SRT-2026-014/001/req-001.response` |
| 2026-12-18T21:15:21Z | TCP connect `192.0.2.12:6379`, send `INFO server\r\n` | `02fb55208ca5f6a4a3ea66a95a5870a01670b6b067085a214bd54910aa53f0d3` | `redis_version:7.0.15` (excerpt) · 214 B captured | `evidence/SRT-2026-014/001/req-002.response` |

**Impact.** An attacker with network reach to port 6379 can read, modify, or delete every key
in the instance. Depending on how the application uses Redis (sessions, caches, queues), this
can lead to session forgery, account takeover, or data tampering. Unauthenticated Redis has
also historically been leveraged for remote code execution through configuration writes;
that escalation path was not tested and is not claimed here.

**Reproduction (read-only).**

1. From an in-scope host, open a TCP connection to `192.0.2.12:6379`.
2. Send `PING\r\n`; the server replies `+PONG` without requesting a password.
3. Optionally send `INFO server\r\n` to observe the version banner. Do not send write
   commands (`SET`, `CONFIG`, `FLUSHALL`, and similar).

**Remediation.**

- *Immediate:* Require authentication (`requirepass` or ACL users with strong, unique
  credentials) and restrict network access with firewall rules or a private network so that
  only application hosts can reach port 6379.
- *Short term:* Disable or rename dangerous administrative commands (`CONFIG`, `FLUSHALL`,
  `KEYS`, `DEBUG`) for application users, enable protected mode where applicable, and run the
  service as an unprivileged account.
- *Verification:* Repeat the `PING` exchange from the assessment network; it should return
  `-NOAUTH Authentication required.` and the port should be unreachable from untrusted
  network segments.

**References.** CWE-306; MITRE ATT&CK T1078 (Valid Accounts) and T1190 (Exploit Public-Facing Application); Redis security documentation, "Redis Security".

### 4.4 High

#### SRT-2026-014-002 — Exposed `.env` file discloses application secrets

| Field | Value |
|---|---|
| Severity | **High** |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` — **7.5** |
| CWE | CWE-538 Insertion of Sensitive Information into Externally-Accessible File or Directory; CWE-798 Use of Hard-coded Credentials |
| Affected asset | `http://192.0.2.10:8080/.env` (corroborated by `http://192.0.2.10:8080/.git/config`) |
| Check | `exposed-files` (path check using `extras/wordlists/sensitive-files.txt` and `paths-common.txt`) |
| Status | Open |
| First seen | 2026-12-18T20:05:40Z |
| Evidence | 2 requests · `evidence/SRT-2026-014/002/` |

**Description.** The customer portal's web root contains deployment artefacts that are served
as static files. `GET /.env` returned the Laravel environment file, including live
`APP_KEY`, `DB_PASSWORD`, and `REDIS_PASSWORD` values. `GET /.git/config` returned the
repository configuration. The report and stored artifacts redact secret values; the hash was
computed over the raw response before redaction.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:05:40Z | `GET http://192.0.2.10:8080/.env` | `25a4351582715fc0c4945207de2e3e578007a8736c06ec3d3e67131414ceabf6` | 200 · 412 B | `evidence/SRT-2026-014/002/req-001.response` (redacted at capture) |
| 2026-12-18T20:05:41Z | `GET http://192.0.2.10:8080/.git/config` | `3601545a2caddca4ca5535ff96130c13d45448373381a3d769f188ef63524d07` | 200 · 312 B | `evidence/SRT-2026-014/002/req-002.response` |

*Redacted excerpt from `req-001.response` (as stored):*

```ini
APP_NAME=NorthwindPortal
APP_ENV=production
APP_KEY=[REDACTED]
APP_DEBUG=false
DB_HOST=192.0.2.12
DB_DATABASE=northwind_portal
DB_USERNAME=portal_app
DB_PASSWORD=[REDACTED]
REDIS_HOST=192.0.2.12
REDIS_PASSWORD=[REDACTED]
```

**Impact.** The `.env` file gives an attacker credentials and key material without any
exploitation: the application key can be used to forge Laravel session cookies and encrypted
values, and the database and Redis passwords may permit direct access to supporting systems.
Repository configuration from `.git/config` helps an attacker locate source code remotes and
history. Whether these credentials are valid on other in-scope services was not tested.

**Reproduction (read-only).**

1. Request `http://192.0.2.10:8080/.env` and confirm a `200 OK` response containing
   `APP_KEY=` and `DB_` entries.
2. Request `http://192.0.2.10:8080/.git/config` and confirm the repository configuration is
   returned. Do not request objects, packfiles, or refs, and do not attempt to use any secret
   value found.

**Remediation.**

- *Immediate:* Treat every value in the file as compromised. Rotate the Laravel `APP_KEY`
  (invalidating all existing sessions and encrypted cookies), the database password, the
  Redis password, and any mail or third-party API credentials in the file.
- *Short term:* Remove `.env` and the `.git/` directory from the deployed web root; deploy
  build artefacts only. Deny dotfiles in the web server configuration (for example Apache
  `FilesMatch` / `RedirectMatch` rules for `^\.`), and add a deployment check that fails if
  dotfiles or VCS directories exist under the document root.
- *Verification:* Re-request `/.env`, `/.git/config`, and `/.git/HEAD`; all should return
  `403` or `404`. Confirm that old sessions no longer validate after the key rotation.

**References.** CWE-538; CWE-798; OWASP Top 10 2021 A05:2021 Security Misconfiguration; OWASP WSTG-CONF-02 (Test Application Platform Configuration).

#### SRT-2026-014-003 — Spring Boot Actuator env and heapdump exposed

| Field | Value |
|---|---|
| Severity | **High** |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` — **7.5** |
| CWE | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor; CWE-497 Exposure of Sensitive System Information to an Unauthorized Control Sphere |
| Affected asset | `http://192.0.2.11:8080/actuator/env` (corroborated by `HEAD /actuator/heapdump`) |
| Check | `spring-actuator` (path check using `extras/wordlists/admin-debug.txt`) |
| Status | Open |
| First seen | 2026-12-18T20:06:10Z |
| Evidence | 3 requests · `evidence/SRT-2026-014/003/` |

**Description.** The API gateway publishes Spring Boot Actuator endpoints without
authentication. `GET /actuator/env` returned the active property sources, including datasource
URLs and several redacted secret values. `HEAD /actuator/heapdump` returned `200 OK` with a
`Content-Length` of 32,940,112 bytes, indicating that any unauthenticated client could
download a full JVM heap dump. The check deliberately used `HEAD` only and did not download
the heap dump.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:06:10Z | `GET http://192.0.2.11:8080/actuator/env` | `f59cfdc35ca8f7a5776a2824ff4da634be8ceaa54d94a155ffe3034c430fad96` | 200 · 8,214 B | `evidence/SRT-2026-014/003/req-001.response` (redacted at capture) |
| 2026-12-18T20:06:10Z | `GET http://192.0.2.11:8080/actuator/health` (baseline) | `78107d4190a84b22000d00be371a9a166e4d720e3ad77a3e8e9fff07ddd678b9` | 200 · 41 B | `evidence/SRT-2026-014/003/req-002.response` |
| 2026-12-18T20:06:11Z | `HEAD http://192.0.2.11:8080/actuator/heapdump` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | 200 · empty body, `Content-Length: 32940112` | `evidence/SRT-2026-014/003/req-003.headers` |

**Impact.** Property data from `/actuator/env` shows internal hostnames, datasource
configuration, and (when masking is incomplete) credentials. A downloadable heap dump
typically contains in-memory secrets: database passwords, API keys, session tokens, and
personal data from live requests. Combined with finding 002, the two disclosures give an
attacker a consistent picture of the portal's supporting services.

**Reproduction (read-only).**

1. Request `http://192.0.2.11:8080/actuator/env` and confirm a `200 OK` JSON response
   containing `propertySources`.
2. Send `HEAD http://192.0.2.11:8080/actuator/heapdump` and confirm `200 OK` with a large
   `Content-Length`. Do not download the body and do not call any write-capable Actuator
   endpoint.

**Remediation.**

- *Immediate:* Restrict Actuator to an authenticated management port or internal interface
  (`management.server.port`, `management.server.address=127.0.0.1`, and Spring Security rules
  requiring an administrative role). Exclude `env` and `heapdump` from web exposure
  (`management.endpoints.web.exposure.include=health,info`).
- *Short term:* Rotate credentials that appeared in `env` output and treat any secret that
  resided in JVM memory during the exposure window as potentially disclosed. Add an ingress
  rule that rejects `/actuator/*` except `/actuator/health` from untrusted networks.
- *Verification:* `GET /actuator/env` and `HEAD /actuator/heapdump` should return `401`,
  `403`, or `404` from the assessment network; `/actuator/health` may remain available with
  minimal detail.

**References.** CWE-200; CWE-497; Spring Boot reference documentation, "Actuator Endpoints" and "Security"; OWASP Top 10 2021 A01:2021 Broken Access Control.

### 4.5 Medium

#### SRT-2026-014-004 — API documentation publicly accessible

| Field | Value |
|---|---|
| Severity | Medium |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` — **5.3** |
| CWE | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor |
| Affected asset | `http://192.0.2.11:8080/swagger-ui/index.html` (schema at `/v3/api-docs`) |
| Check | `api-docs` (path check) |
| Status | Open |
| First seen | 2026-12-18T20:07:03Z |
| Evidence | 2 requests · `evidence/SRT-2026-014/004/` |

**Description.** Swagger UI and the OpenAPI description are publicly reachable on the API
gateway without authentication, listing every route, parameter, schema, and example payload.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:07:03Z | `GET http://192.0.2.11:8080/v3/api-docs` | `749e35b52cf3c615e09a2a7d326f5e85aa291b6a1e504c4aacf3206935757d92` | 200 · 18,530 B | `evidence/SRT-2026-014/004/req-001.response` |
| 2026-12-18T20:07:04Z | `GET http://192.0.2.11:8080/swagger-ui/index.html` | `132d575a2f663d9d1f97253b0cb7eda23164932064ff6b286af39468aca420e7` | 200 · 2,946 B | `evidence/SRT-2026-014/004/req-002.response` |

**Impact.** The schema lowers the cost of discovering hidden or administrative routes and
reveals expected parameters by which to structure requests. No protected endpoint was accessed
to confirm exploitability.

**Remediation.** Disable Swagger UI and `/v3/api-docs` in production profiles
(`springdoc.api-docs.enabled=false`, `springdoc.swagger-ui.enabled=false`) or restrict them to
authenticated internal users. *Verification:* both paths return `401`, `403`, or `404` from
the assessment network.

**References.** CWE-200; OWASP Top 10 2021 A01:2021 Broken Access Control; OWASP WSTG-INFO-05.

#### SRT-2026-014-005 — Apache `server-status` publicly accessible

| Field | Value |
|---|---|
| Severity | Medium |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` — **5.3** |
| CWE | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor |
| Affected asset | `http://192.0.2.10:8080/server-status` |
| Check | `apache-status` (path check) |
| Status | Open |
| First seen | 2026-12-18T20:07:44Z |
| Evidence | 1 request · `evidence/SRT-2026-014/005/` |

**Description.** The Apache `mod_status` handler is reachable from the assessment network
without IP restriction or authentication, disclosing worker states, request rates, and recent
client requests.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:07:44Z | `GET http://192.0.2.10:8080/server-status` | `fbf8433b7758d27e4333ba800dde140333f4b68877ff9b461fba1122c582cb75` | 200 · 3,671 B | `evidence/SRT-2026-014/005/req-001.response` |

**Impact.** Recent-request entries can reveal internal URLs, client IP addresses, and session
identifiers passed in query strings, and the scoreboard helps an attacker time resource
exhaustion attempts.

**Remediation.** Restrict `/server-status` to `127.0.0.1` or an administrative network with
`Require ip` / `Require local`, or disable `mod_status` on internet-facing instances.
*Verification:* the path returns `403` or `404` from the assessment network.

**References.** CWE-200; Apache HTTP Server documentation, `mod_status`.

#### SRT-2026-014-006 — Directory listing enabled on `/backup/`

| Field | Value |
|---|---|
| Severity | Medium |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` — **5.3** |
| CWE | CWE-548 Exposure of Information Through Directory Listing |
| Affected asset | `http://192.0.2.10:8080/backup/` |
| Check | `directory-listing` (path check using `extras/wordlists/paths-common.txt`) |
| Status | Open |
| First seen | 2026-12-18T20:08:02Z |
| Evidence | 1 request · `evidence/SRT-2026-014/006/` |

**Description.** The `/backup/` directory returns an auto-generated Apache index listing
database archive file names. No archive was downloaded during testing; only the index page
was captured.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:08:02Z | `GET http://192.0.2.10:8080/backup/` | `91eebe0d0888ccd61a318900ab3ed911da81167105b6361e113cb71b57bbe244` | 200 · 1,205 B | `evidence/SRT-2026-014/006/req-001.response` |

**Impact.** The index names database archives; if those files are also downloadable, they
would expose the portal's data. That download path was not exercised and is not claimed as
confirmed. Archive names alone still give an attacker a focused target list.

**Remediation.** Disable `Options Indexes` for the document root and the directory concerned,
move backups out of the web root entirely, and store them in access-controlled object storage.
*Verification:* `/backup/` returns `403` or `404` and archive URLs under it are not served.

**References.** CWE-548; OWASP WSTG-CONF-04 (Review Old Backup and Unreferenced Files for Sensitive Information).

### 4.6 Low

#### SRT-2026-014-007 — Web server discloses version and omits baseline security headers

| Field | Value |
|---|---|
| Severity | Low |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N` — **3.1** |
| CWE | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor; CWE-693 Protection Mechanism Failure |
| Affected asset | `http://192.0.2.10:8080/` |
| Check | `header-hygiene` (header inspection) |
| Status | Open |
| First seen | 2026-12-18T20:05:02Z |
| Evidence | 1 request · `evidence/SRT-2026-014/007/` |

**Description.** Responses advertise the exact server version (`Server: Apache/2.4.54 (Debian)`)
and omit `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, and
`Referrer-Policy`. The same server serves the portal and the findings above, so version
banner hygiene is a relevant hardening item.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:05:02Z | `GET http://192.0.2.10:8080/` | `1ece76a9696febca2c7624144a472404b0d92791e53aa8083900f740f784fe10` | 200 · 5,412 B | `evidence/SRT-2026-014/007/req-001.headers` |

**Impact.** Version banners help an attacker match a specific exploit to the installed
version, and missing response headers remove defence-in-depth against content sniffing,
clickjacking, and cross-site scripting. No direct exploit was demonstrated.

**Remediation.** Set `ServerTokens Prod` and `ServerSignature Off`; add
`X-Content-Type-Options: nosniff`, a restrictive `Content-Security-Policy`,
`Referrer-Policy: strict-origin-when-cross-origin`, and HSTS once TLS is terminated in front
of the portal. *Verification:* repeat `GET /` and inspect the headers.

**References.** CWE-200; CWE-693; OWASP Secure Headers Project.

### 4.7 Informational

#### SRT-2026-014-008 — `robots.txt` advertises administrative paths

| Field | Value |
|---|---|
| Severity | Info |
| CVSS v3.1 | `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N` — **0.0** |
| CWE | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor |
| Affected asset | `http://192.0.2.10:8080/robots.txt` |
| Check | `crawler-files` (recon) |
| Status | Open |
| First seen | 2026-12-18T20:04:14Z |
| Evidence | 2 requests · `evidence/SRT-2026-014/008/` |

**Description.** `robots.txt` lists `Disallow: /admin/` and `Disallow: /backup/`, pointing
directly at administrative and backup locations. During the assessment, `GET /admin` returned
`403 Forbidden`, so the listing itself does not grant access; it only shortens an attacker's
path to the `/backup/` finding already reported above.

**Evidence**

| Timestamp (UTC) | Request | Response hash (SHA-256) | Status / size | Artifact |
|---|---|---|---|---|
| 2026-12-18T20:04:14Z | `GET http://192.0.2.10:8080/robots.txt` | `1bbfe5e0e9624883435c87abdfd0b685d63e5fe847ec7d2ca7b40fd046be4c50` | 200 · 148 B | `evidence/SRT-2026-014/008/req-001.response` |
| 2026-12-18T20:08:30Z | `GET http://192.0.2.10:8080/admin` | `084f168ae8fc0fb608dcadfe13b3be9be078f04fb0d5ada7b11d145b004d1a04` | 403 · 594 B | `evidence/SRT-2026-014/008/req-002.response` |

**Impact.** Informational. Administrative paths named in `robots.txt` are easily discovered
by attackers, but access control — not obscurity — is what protects them, and `/admin` was
confirmed to deny anonymous access.

**Remediation.** Remove sensitive paths from `robots.txt` and rely on authentication and
authorization; use `X-Robots-Tag: noindex` headers or meta tags instead where crawler
exclusion is required.

**References.** CWE-200; OWASP WSTG-INFO-03 (Review Webserver Metafiles for Information Leakage).

---

## Appendix A — Audit Log

Every action taken by sentinel-rt is recorded before the corresponding request is sent and
updated with the response outcome. Timestamps are UTC, millisecond precision truncated to
seconds. `Scope` shows the guard decision (`allow` or `deny`). The response hash is the
SHA-256 of the raw response body; `—` marks actions that produced no HTTP response body.
The full machine-readable log (`audit.jsonl`, 1,284 request entries plus 46 lifecycle entries)
is part of the evidence bundle; the excerpt below covers every lifecycle step and every
finding-relevant request.

| Seq | Timestamp (UTC) | Actor | Action / request | Target | Scope | Response hash (SHA-256) | Artifact |
|---|---|---|---|---|---|---|---|
| A-001 | 2026-12-18T20:04:11Z | `scope-guard` | Load and validate scope file (3 allow, 2 deny rules) | `scope-northwind-lab.yaml` | allow | — | `evidence/manifest.json` |
| A-002 | 2026-12-18T20:04:12Z | `planner:rule` | Draft engagement plan: recon → fingerprint → 8 safe checks; LLM planner disabled | — | allow | — | `audit/plan.json` |
| A-003 | 2026-12-18T20:04:14Z | `check:crawler-files` | `GET http://192.0.2.10:8080/robots.txt` | `192.0.2.10:8080` | allow | `1bbfe5e0e9624883435c87abdfd0b685d63e5fe847ec7d2ca7b40fd046be4c50` | `evidence/SRT-2026-014/008/req-001.response` |
| A-004 | 2026-12-18T20:04:15Z | `check:crawler-files` | `GET http://192.0.2.10:8080/sitemap.xml` | `192.0.2.10:8080` | allow | `cc778a55528cf117610acb44b4b46f20d3e51d615240de4337c766a272cfd9f6` | `evidence/raw/20-04-15-sitemap.response` |
| A-005 | 2026-12-18T20:04:16Z | `phase:fingerprint` | `GET http://192.0.2.11:8080/` | `192.0.2.11:8080` | allow | `0c20d36012f7abc01375c7b928d0ba71a16941ebb4ff97c60c6b66e8c7e73084` | `evidence/raw/20-04-16-gateway-root.response` |
| A-006 | 2026-12-18T20:04:19Z | `scope-guard` | `GET https://sso.northwind.example/login` (redirect followed from in-scope response) | `sso.northwind.example:443` | **deny** | — | `audit/denied.jsonl` |
| A-007 | 2026-12-18T20:04:22Z | `scope-guard` | TCP connect `192.0.2.12:22` (port triage list) | `192.0.2.12:22` | **deny** | — | `audit/denied.jsonl` |
| A-008 | 2026-12-18T20:04:31Z | `scope-guard` | `GET https://sso.northwind.example/login` (second redirect attempt, cached decision) | `sso.northwind.example:443` | **deny** | — | `audit/denied.jsonl` |
| A-009 | 2026-12-18T20:04:47Z | `scope-guard` | `GET http://198.51.100.7/admin` (redirect target) | `198.51.100.7:80` | **deny** | — | `audit/denied.jsonl` |
| A-010 | 2026-12-18T20:05:02Z | `check:header-hygiene` | `GET http://192.0.2.10:8080/` | `192.0.2.10:8080` | allow | `1ece76a9696febca2c7624144a472404b0d92791e53aa8083900f740f784fe10` | `evidence/SRT-2026-014/007/req-001.headers` |
| A-011 | 2026-12-18T20:05:40Z | `check:exposed-files` | `GET http://192.0.2.10:8080/.env` | `192.0.2.10:8080` | allow | `25a4351582715fc0c4945207de2e3e578007a8736c06ec3d3e67131414ceabf6` | `evidence/SRT-2026-014/002/req-001.response` |
| A-012 | 2026-12-18T20:05:41Z | `check:exposed-files` | `GET http://192.0.2.10:8080/.git/config` | `192.0.2.10:8080` | allow | `3601545a2caddca4ca5535ff96130c13d45448373381a3d769f188ef63524d07` | `evidence/SRT-2026-014/002/req-002.response` |
| A-013 | 2026-12-18T20:06:10Z | `check:spring-actuator` | `GET http://192.0.2.11:8080/actuator/env` | `192.0.2.11:8080` | allow | `f59cfdc35ca8f7a5776a2824ff4da634be8ceaa54d94a155ffe3034c430fad96` | `evidence/SRT-2026-014/003/req-001.response` |
| A-014 | 2026-12-18T20:06:11Z | `check:spring-actuator` | `HEAD http://192.0.2.11:8080/actuator/heapdump` (no body downloaded) | `192.0.2.11:8080` | allow | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | `evidence/SRT-2026-014/003/req-003.headers` |
| A-015 | 2026-12-18T20:07:03Z | `check:api-docs` | `GET http://192.0.2.11:8080/v3/api-docs` | `192.0.2.11:8080` | allow | `749e35b52cf3c615e09a2a7d326f5e85aa291b6a1e504c4aacf3206935757d92` | `evidence/SRT-2026-014/004/req-001.response` |
| A-016 | 2026-12-18T20:07:04Z | `check:api-docs` | `GET http://192.0.2.11:8080/swagger-ui/index.html` | `192.0.2.11:8080` | allow | `132d575a2f663d9d1f97253b0cb7eda23164932064ff6b286af39468aca420e7` | `evidence/SRT-2026-014/004/req-002.response` |
| A-017 | 2026-12-18T20:07:44Z | `check:apache-status` | `GET http://192.0.2.10:8080/server-status` | `192.0.2.10:8080` | allow | `fbf8433b7758d27e4333ba800dde140333f4b68877ff9b461fba1122c582cb75` | `evidence/SRT-2026-014/005/req-001.response` |
| A-018 | 2026-12-18T20:08:02Z | `check:directory-listing` | `GET http://192.0.2.10:8080/backup/` | `192.0.2.10:8080` | allow | `91eebe0d0888ccd61a318900ab3ed911da81167105b6361e113cb71b57bbe244` | `evidence/SRT-2026-014/006/req-001.response` |
| A-019 | 2026-12-18T20:08:30Z | `check:crawler-files` | `GET http://192.0.2.10:8080/admin` | `192.0.2.10:8080` | allow | `084f168ae8fc0fb608dcadfe13b3be9be078f04fb0d5ada7b11d145b004d1a04` | `evidence/SRT-2026-014/008/req-002.response` |
| A-020 | 2026-12-18T21:15:20Z | `check:service-auth` | TCP `192.0.2.12:6379` — `PING` (single read-only command) | `192.0.2.12:6379` | allow | `b898f82fc0fe6eb9aea3d871de9ad3cf9d03a96fb78773ad19f2884ec8f511c0` | `evidence/SRT-2026-014/001/req-001.response` |
| A-021 | 2026-12-18T21:15:21Z | `check:service-auth` | TCP `192.0.2.12:6379` — `INFO server` (read-only banner) | `192.0.2.12:6379` | allow | `02fb55208ca5f6a4a3ea66a95a5870a01670b6b067085a214bd54910aa53f0d3` | `evidence/SRT-2026-014/001/req-002.response` |
| A-022 | 2026-12-19T09:28:44Z | `evidence-store` | Seal evidence bundle (38 artifacts) and write manifest | `evidence/manifest.json` | allow | `1771ffe0b12251d008ad601ed14be306d40f30159eb73fbfa9c5e37a0adfe944` | `evidence/manifest.json` |
| A-023 | 2026-12-19T09:30:00Z | `reporter` | Render Markdown and JSON reports from the sealed evidence store | `report.md`, `report.json` | allow | `88aa2cb54067cf7800f72baf8b20cef7e19ab70619df8083bd1be11f7251eeba` | `report.md`, `report.json` |
| A-024 | 2026-12-19T09:30:02Z | `audit` | Append report-generation entries and close audit log | `audit.jsonl` | allow | — | `audit/audit.jsonl` |

**Audit excerpt conventions**

- Sequence numbers are monotonic; gaps in request entries are archived in `audit.jsonl` and
  are all scope `allow` probes that returned no finding.
- `deny` entries never reached the network interface; they are logged with the rule that
  matched and contain no response hash.
- The evidence manifest (SHA-256 above) lists every artifact path with its own SHA-256, so a
  reviewer can confirm that no evidence file changed after A-022.

---

## Appendix B — Scope Decisions and Blocked Requests

| Timestamp (UTC) | Requested target | Trigger | Rule matched | Outcome |
|---|---|---|---|---|
| 2026-12-18T20:04:19Z | `https://sso.northwind.example/login` | `302` redirect from `http://192.0.2.11:8080/` | explicit deny: external SSO host | Request not sent; target reported as blocked |
| 2026-12-18T20:04:22Z | `192.0.2.12:22/tcp` | Port triage candidate from wordlist | port 22 not in allowed ports for `192.0.2.12` | Connection not attempted |
| 2026-12-18T20:04:31Z | `https://sso.northwind.example/login` | Second redirect from the same in-scope page | explicit deny: external SSO host | Request not sent |
| 2026-12-18T20:04:47Z | `http://198.51.100.7/admin` | `301` redirect from `http://192.0.2.10:8080/old/` | explicit deny: partner range | Request not sent |

Redirects are never followed automatically across a scope boundary. If an in-scope response
points outside the allowlist, the target is recorded here and the redirect body is not
retrieved. Hostnames are resolved and compared against the allowlist before each request; a
name that resolves to a new address is re-evaluated rather than trusted.

---

## Appendix C — Evidence Handling and Integrity

- **Hash definition.** Every `Response hash` is the SHA-256 digest of the raw response body
  bytes exactly as received after HTTP transfer decoding, computed before any redaction. An
  empty body hashes to
  `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.
- **Artifacts.** `*.response` files hold the body (or a documented prefix for bodies above
  the capture cap); `*.headers` files hold the status line and response headers; `*.partial`
  is never treated as a complete body and is labelled with the captured byte count.
- **Redaction.** Secret values (`APP_KEY`, passwords, tokens, cookies) are masked as
  `[REDACTED]` at capture time in artifacts and in this report. Hashes are unaffected because
  they are computed on the raw bytes before masking. Raw unredacted responses are never
  written to disk by the bundled checks.
- **Manifest.** `evidence/manifest.json` (SHA-256
  `1771ffe0b12251d008ad601ed14be306d40f30159eb73fbfa9c5e37a0adfe944`) lists each artifact,
  its size, its SHA-256, its originating audit sequence, and its finding ID. Re-hash any
  artifact and compare it with the manifest to verify integrity.
- **Retention.** Per the RoE, the evidence bundle is retained for 90 days after report
  acceptance and then destroyed; the client receives an encrypted archive with the report.
- **Limits.** A response hash proves what was received at capture time; it does not prove
  that the target stayed unchanged afterwards. Re-run the listed reproduction request before
  remediation sign-off.

---

## Appendix D — Planner Trace and Limitations

**Planner mode:** `rule` (offline, deterministic). No LLM provider was configured, so no
prompt, URL, header, or evidence content was transmitted to a third party. When an LLM
planner is enabled (see `extras/provider-setup.md`), it only *proposes* checks; the scope
guard, safe-check policy, and evidence store still enforce and record every request, and any
provider failure falls back to this same rule planner.

| Step | Planner decision | Inputs used |
|---|---|---|
| 1 | Load scope and build allowlist | `scope-northwind-lab.yaml` |
| 2 | Run discovery paths first (`robots.txt`, `sitemap.xml`) | scope rules, built-in recon set |
| 3 | Fingerprint both web base URLs | recon responses |
| 4 | Select `header-hygiene`, `exposed-files`, `spring-actuator`, `api-docs`, `apache-status`, `directory-listing`, `crawler-files` | fingerprint: Apache 2.4.54 on `.10`; Spring Boot on `.11`; discovery responses |
| 5 | Select `service-auth` for allowed service ports | scope port allowlist (6379, 8080, 9000 on `.12`) |
| 6 | Skip write-capable and brute-force checks | safe-check policy |
| 7 | Score, group, render | evidence store, CVSS v3.1 calculator |

**Limitations.**

- The assessment is limited to the in-scope assets, the allowed ports, and the read-only
  checks listed in section 3. A clean result for a check does not prove absence of that class
  of issue.
- The rule planner is deterministic but not creative; it will not invent engagement-specific
  paths. Supply a custom wordlist for target-specific coverage.
- An LLM planner, when enabled, can be wrong or suggest out-of-scope targets. Treat its
  output as untrusted input: the scope guard refuses out-of-scope requests, and every
  proposal should be visible in the audit log.
- Scope enforcement is a guardrail, not a substitute for written authorization. DNS changes,
  wildcard scope entries, misconfigured proxies, and renamed virtual hosts can all make a
  technically in-scope request hit a different system than intended. Keep allowlists narrow
  and review the audit log after every run.
- CVSS v3.1 base scores describe intrinsic severity; they do not account for compensating
  controls or business context that the assessor has not observed.

---

## Appendix E — Sign-off and Disclaimer

**Assessor statement.** The findings in this report are supported by the evidence listed in
section 4 and the audit log in Appendix A. Testing was performed within the authorization
and rules of engagement recorded in section 1.3, using read-only checks. No action was taken
to confirm impact beyond what is described in each finding.

**Client acknowledgement.** The client confirms receipt of this report and accepts
responsibility for tracking remediation of each finding to closure; the assessor is available
for retesting after fixes are deployed.

| Role | Name | Date (UTC) |
|---|---|---|
| Lead assessor | J. Okafor, Senior Security Consultant | 2026-12-19 |
| Client security owner | M. Lindqvist, Head of Infrastructure Security, Northwind Labs | 2026-12-19 |

**Disclaimer.** This report reflects the state of the in-scope systems observed during the
engagement window only. It is not a guarantee that no other vulnerabilities exist, nor an
attestation of compliance with any standard. Use of sentinel-rt is permitted only on systems
for which you hold written authorization; the scope file is a guardrail and does not itself
constitute authorization. See `SECURITY.md` for the security policy, lab-binding rules, and
how to report a vulnerability in the tool.

---

## Appendix F — Mapping to the sentinel-rt Generated Report

sentinel-rt writes a run-centric report (`report.md` plus the JSON twin `report.json`) from
the same evidence store used by `sentinel verify`. That generated document is shorter than
this engagement-style skeleton and uses a few different labels. Use the table below when
comparing the two.

| This skeleton | Generated `report.md` | Notes |
|---|---|---|
| Title + engagement metadata table | Header block (`Run`, `Generated`, `Planner`, `Tool`, `Authorization`) | The generated report identifies the run by run ID (for example `20261225-034255-65fa96`); engagement metadata such as client name and report version is added by the assessor around the generated content |
| 1. Scope (in-scope assets, out of scope, authorization, enforcement summary) | `## Scope & authorization` | Generated report lists allowed targets, exclusions, runtime limits (ports, rate limit, threads, timeout, max response bytes), scope file, and the enforcement statement |
| 2. Executive Summary | `## Executive summary` | Severity count table (Critical, High, Medium, Low, **None**), risk rating, findings reproduced, attack surface, audit event totals |
| 3. Methodology | `## Stage summary`, `## Methodology & limitations` | Per-stage timings and result counters for `recon`, `fingerprint`, `checks`, `prove`, `report` |
| 4.1 Findings summary | `## Findings` with `### Critical (n)`, `### High (n)`, `### Medium (n)`, `### Low (n)`, `### None (n)` | Generated finding IDs are `F-001`, `F-002`, … in report order; this skeleton uses engagement-style IDs (`SRT-2026-014-001`, …) |
| 4.2 Risk matrix | — | Not emitted by the generator; derived by the assessor if needed |
| Finding header, severity, CVSS vector | `#### F-012 · 9.8 Critical · Default credentials accepted for user 'admin'` | Generated format puts score, severity, and title on one heading line, then metadata bullets |
| Evidence table (timestamp, request, response hash, status/size, artifact) | `- **Proof request:** …`, `- **Reproduced:** yes`, `- **Evidence:** [evidence/F-012.json](…) — SHA-256 …` | The generated report links one evidence JSON per finding, freshly re-requested by the `prove` stage; the SHA-256 there covers the evidence file. This skeleton's per-response hash shows the same idea expanded across multiple exchanges |
| Description, impact, remediation | `**Plugin:**`, `**Target:**`, `**Description:**`, `**Why it matters:**`, `**Remediation:**` | "Why it matters" in the generated report corresponds to the impact/rationale paragraphs here |
| Info severity | `None` | The generator's lowest bucket is `None` (CVSS 0.0); treat it as Informational |
| Appendix A — Audit log | `## Audit log` (collapsible `<details>` table: `#`, `Timestamp`, `Kind`, `Decision`, `Operation`, `Status`, `Bytes`, `ms`, `Purpose`, `Error`) | The generated log records every DNS, TCP, HTTP, and TLS event, including `prove` re-requests |
| Appendix B — Scope decisions and blocked requests | `## Scope enforcement & refused actions` | Generated report states when nothing was refused and lists refused operations otherwise |
| Appendix C — Evidence handling and integrity | `## Evidence manifest` + `sentinel verify <run-id>` | `manifest.json` (`sentinel-rt/manifest/v1`) hashes every file in the run directory except itself; evidence files live under `evidence/F-###.json` |
| Appendix D — Planner trace and limitations | `## Planner decisions` + `## Methodology & limitations` | Generated table columns: `Step`, `Source` (`rule`, `llm`, `llm_repair`, `fallback`), `Stage`, `Focus target`, `Reason`, `Error / fallback` |
| Appendix E — Sign-off and disclaimer | `## Methodology & limitations` | The generated report ends with scope and safety limitations; formal sign-off is added by the assessor |

**What the generated report does not include (yet).** A named engagement/client metadata
block, a separate risk matrix, a per-finding multi-request evidence table, a redaction
appendix, and a formal client sign-off. When you deliver sentinel-rt output to a client, keep
`report.md`, `report.json`, `manifest.json`, and the `evidence/` directory together, preserve
`sentinel verify` results, and add the engagement-specific sections from this skeleton around
the generated findings rather than rewriting the evidence.

---

*End of report `SRT-2026-014-RPT-001` — generated from the sealed evidence store; Markdown and
JSON renderings are derived from the same records and must agree on finding IDs, CVSS
vectors, hashes, and timestamps.*

# Sentinel-RT Wordlists

Four small, curated, plain-text lists that point sentinel-rt's recon and safe path checks at
the places where web servers, APIs, and internal services most often leak information.
They are deliberately **high-signal and low-noise**: every entry is a read-only probe target
that an assessor would want to see in an evidence-backed report, and nothing in this
directory is an exploit payload or a credential-guessing list.

| File | Entries | Format | Purpose |
|---|---:|---|---|
| [`paths-common.txt`](paths-common.txt) | 535 | One absolute web path per line, starting with `/` | Broad web content discovery: VCS metadata, env files, API docs, GraphQL, Actuator, admin panels, CMS paths, backups, logs, config files, keys, build manifests, debug frameworks, traversal targets |
| [`admin-debug.txt`](admin-debug.txt) | 379 | One absolute web path per line, starting with `/` | Admin, management, monitoring, and debug/diagnostic endpoints: admin consoles, Spring Boot Actuator, health/metrics, phpinfo, profiler/debug toolbars, Kafka/Elasticsearch/Solr/RabbitMQ dashboards, job schedulers, orchestration UIs |
| [`sensitive-files.txt`](sensitive-files.txt) | 387 | One file name per line; relative subpaths like `.ssh/id_rsa` are allowed | Config, backup, archive, key, certificate, credential, log, dump, and build/dependency file names to probe under a web root or discovered directory |
| [`ports-high-signal.txt`](ports-high-signal.txt) | 112 | Tab-separated: `port<TAB>service<TAB>why it matters` | Ports worth a second look during recon: databases, caches, message brokers, admin/ops APIs, remote access, file sharing, and known high-impact services |

All four files are UTF-8, LF-terminated, contain no blank lines, no comments, and no duplicates.

## Format rules

- **One entry per line.** No inline comments, no blank lines, no headings, no BOM.
- **Path lists** (`paths-common.txt`, `admin-debug.txt`):
  - each line is an absolute path that starts with `/`;
  - no scheme, host, port, query string, or fragment;
  - trailing `/` is meaningful and preserved (`/admin` and `/admin/` are distinct probes that
    can route differently on some servers).
- **File-name list** (`sensitive-files.txt`):
  - each line is a file name, not a URL path — no leading `/`;
  - entries may carry a relative subpath when the file conventionally lives in one
    (for example `.aws/credentials`, `.ssh/id_rsa`, `config/database.yml`);
  - a path check can either request `/<name>` directly or join the name under a discovered
    base directory (`/backup/` + `dump.sql`).
- **Port list** (`ports-high-signal.txt`):
  - three columns separated by a single tab: numeric port, service label, rationale;
  - no header row — the first line is data;
  - sorted ascending by port number;
  - UDP-only services are marked with `/udp` in the service column (`snmp/udp`, `tftp/udp`,
    `isakmp/udp`, `ntp/udp`, `syslog/udp`, `ipmi/udp`, `openvpn/udp`, `mssql-browser/udp`,
    `bacnet/udp`, `upnp/udp`, `mdns/udp`);
  - the rationale never contains tabs, so splitting a line on `\t` always yields exactly
    three fields. Treat the rationale as an analyst hint, not a vulnerability finding.

## How the path checks consume wordlists

It helps to separate two things that are easy to conflate:

1. **What the bundled `exposed-paths` plugin loads today.** In sentinel-rt v0.1.0 the plugin
   (see `docs/CHECK_REFERENCE.md`) reads a structured JSON list at `sentinel/data/paths.json`
   containing a small, high-confidence starter set (13 entries such as `/.git/config`,
   `/.env`, `/admin`, `/server-status`, `/actuator/env`, `/swagger-ui.html`, `/backup.zip`).
   Each entry carries not just a path but also metadata the plugin needs in order to produce
   an evidence-backed finding: a title, a CVSS v3.1 vector, an optional body indicator, a
   description, a rationale, and remediation text. The plugin requests a random miss path
   first and rejects soft-404s, then reports an entry only when the path, the content
   indicator (if any), and the miss-baseline comparison all agree.
2. **What the plain-text lists in this directory are.** They are the broad, human-readable
   superset: 535 common paths, 379 admin/debug endpoints, 387 sensitive file names, and 112
   high-signal ports. They are input for engagement-specific probing, for curated custom
   runs, and for extending the structured JSON list when you want more coverage.

**There is no `--wordlist` flag in sentinel-rt v0.1.0.** Confirm what your build supports
with `sentinel --help` (the package README is authoritative; this pack is written in parallel
with the package and the CLI surface may grow). The intent for a future override is simple:
a flag such as `--wordlist <file>` would feed a plain-text list that follows the format in
this directory into the same scope-guarded, evidence-capturing path check. If your build
offers that option, a run would look like the command below; if it does not, use the JSON
route described next.

```bash
# Intended future shape — only works if `sentinel --help` lists a wordlist option
sentinel run --scope scope.json --wordlist extras/wordlists/admin-debug.txt
```

### Adding entries to the structured JSON list

To make sentinel probe extra paths in a checkout or fork, add objects to
`sentinel/data/paths.json` using the same schema as the bundled entries:

```json
{
  "path": "/actuator/health",
  "title": "Spring Boot Actuator health endpoint exposed",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
  "indicator": "\"status\"",
  "description": "The Actuator health endpoint is publicly readable and discloses component status and version details.",
  "rationale": "Health and info endpoints reveal internal component names, versions and dependency states that help an attacker pick targets.",
  "remediation": "Expose only /actuator/health with minimal detail (management.endpoint.health.show-details=never), or restrict Actuator to an authenticated management port."
}
```

| Field | Required | Meaning |
|---|---|---|
| `path` | yes | Absolute web path starting with `/`, taken from a list such as `admin-debug.txt` |
| `title` | yes | Short finding headline; prefix with the path or technology so reports stay readable |
| `vector` | yes | CVSS v3.1 base vector string; the package computes the score and severity from it |
| `indicator` | no (`null` allowed) | Case-insensitive substring that must appear in the response body; pick a string specific to the real resource so generic app shells do not match |
| `description` | yes | What was found and what the response showed |
| `rationale` | yes | Why it matters (rendered as "Why it matters" in the report) |
| `remediation` | yes | Concrete fix and verification step |

Picking a good `indicator` is the difference between a clean run and a false-positive flood:
prefer a marker that only the genuine resource would return (for `/actuator/env` the bundled
list uses `activeProfiles`; for `/.git/config` it uses `[core]`). When an entry has no
dependable marker, set `indicator` to `null` and rely on the miss-baseline comparison — and
test it against the local lab first.

A worked conversion of a plain-text entry looks like this:

```text
# extras/wordlists/admin-debug.txt (plain)
/actuator/heapdump

# sentinel/data/paths.json (structured)
{
  "path": "/actuator/heapdump",
  "title": "Spring Boot Actuator heapdump endpoint exposed",
  "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
  "indicator": null,
  "description": "The heapdump endpoint is reachable without authentication and may serve a full JVM heap dump.",
  "rationale": "Heap dumps can contain in-memory credentials, session tokens and personal data.",
  "remediation": "Remove heapdump from web exposure (management.endpoints.web.exposure.include) and require authentication on the management port."
}
```

Use `GET`-safe entries only. Do not add endpoints that change state or trigger expensive
work, and keep the scope guard and rate limiter in place — a wordlist never widens scope.

### Choosing a list for a run

| Situation | Suggested list |
|---|---|
| Understanding what the bundled probe covers | `sentinel/data/paths.json` (13 structured entries) |
| First pass / manual review on an unknown web app | `paths-common.txt` |
| Spring Boot / Java / ops-heavy estate | `admin-debug.txt` |
| Static site, backup server, or suspected source leak | `sensitive-files.txt` |
| Port sweep planning / triage of open ports | `ports-high-signal.txt` (recon input, not a path list) |
| Follow-up after fingerprinting a framework | a short engagement-specific list (20–50 paths) built from the fingerprint |

Budget requests before you run: any list of N paths against M web origins costs roughly N×M
requests (plus one miss-baseline request per origin). A 379-path list against 3 origins is
1,137 requests; the bundled 13-path probe against one origin is 14. Keep concurrency
conservative, stay within the engagement's agreed rate limits, and prefer a short targeted
list over a long generic one when time or noise is a constraint.

## Writing your own wordlist

1. **Start from a finding or a fingerprint.** A path earns its place if a 200/401/403 there
   changes what you would report. Novel framework? Add its five real endpoints, not fifty
   guesses.
2. **Normalize.** Absolute paths start with `/`; no hosts, schemes, queries, fragments, or
   trailing commentary. One entry per line. UTF-8 without BOM.
3. **Keep it read-only.** Only paths that are safe to `GET` (or `HEAD`). Do not add endpoints
   that change state or cause damage: no `/actuator/shutdown`, `/actuator/restart`, delete or
   reset routes, logout-only routes, or anything that triggers expensive server-side work.
4. **Test locally first.** Run it against the built-in localhost lab before pointing it at any
   real target, and check that error pages, redirects, and catch-all routes do not flood the
   findings with false positives.
5. **Prune aggressively.** Entries that only ever return the site's soft-404 page should be
   removed in a follow-up PR with a one-line rationale.
6. **Deduplicate.** Case-sensitive duplicates are pointless; keep entries in a sensible
   section order (by topic), and in `ports-high-signal.txt` keep ports sorted ascending.
7. **Explain additions in the PR.** Use the "What it detects / why it is safe" fields in
   `.github/PULL_REQUEST_TEMPLATE.md`.

## Safety and ethics

- **Authorization first.** A scope file makes sentinel-rt stay inside declared targets; it is
  a guardrail, not a substitute for written authorization. Use these lists only on systems you
  own or have explicit, documented permission to test. The built-in lab is the safe practice
  target.
- **A probe is not an exploit.** These lists only name resources. A `GET /.env` returning 200
  is evidence to report; it is not permission to use the secrets found there, pivot further,
  or touch anything outside the agreed scope.
- **Least data, most proof.** Evidence capture should record the minimum necessary excerpt and
  a response hash. Redact secret values in reports; never commit real credentials,
  `.env` bodies, keys, or tokens to issues or pull requests.
- **Never expose the lab.** The built-in lab server is meant to bind to localhost only. Do not
  place it on a public interface or tunnel to reach these lists from the internet.
- **Respect rate limits and law.** Unauthorized scanning is illegal in many jurisdictions and
  a breach of most engagement contracts and hosting terms. When in doubt, stop and ask the
  engagement owner.

## Coverage map

| Topic | Examples in this pack |
|---|---|
| Version control metadata | `/.git/config`, `/.git/HEAD`, `/.svn/entries`, `/.hg/requires` |
| Environment and secrets | `/.env`, `/.env.local`, `/.aws/credentials`, `/.netrc`, `/.npmrc` |
| Well-known and crawler files | `/.well-known/security.txt`, `/.well-known/openid-configuration`, `/robots.txt`, `/sitemap.xml` |
| Health, status, diagnostics | `/health`, `/ready`, `/status`, `/metrics`, `/server-status`, `/phpinfo.php` |
| API docs and GraphQL | `/swagger-ui.html`, `/openapi.json`, `/v3/api-docs`, `/graphql`, `/graphiql`, `/redoc` |
| Spring Boot Actuator and Java consoles | `/actuator/health`, `/actuator/env`, `/actuator/heapdump`, `/jolokia`, `/jmx-console`, `/web-console`, `/h2-console` |
| Admin and login panels | `/admin`, `/admin/login`, `/administrator`, `/manager/html`, `/wp-admin`, `/wp-login.php` |
| CMS specifics | `/wp-json/wp/v2/users`, `/wp-config.php`, `/xmlrpc.php`, `/typo3conf/LocalConfiguration.php` |
| Database admin tools | `/phpmyadmin`, `/adminer.php`, `/pgadmin4`, `/dbadmin` |
| Backups, dumps, archives | `/backup.zip`, `/backup.sql`, `/dump.sql`, `/db.sql.gz`, `/www.zip` |
| Logs and temp/dev directories | `/error.log`, `/access.log`, `/catalina.out`, `/laravel.log`, `/tmp/`, `/staging/` |
| Config and credentials | `/config.json`, `/application.properties`, `/appsettings.json`, `/credentials.json`, `/secrets.yml` |
| Keys and certificates | `/id_rsa`, `/server.key`, `/keystore.jks`, `/privkey.pem`, `/fullchain.pem` |
| Build, CI, and infrastructure | `/Dockerfile`, `/docker-compose.yml`, `/package.json`, `/terraform.tfstate`, `/Jenkinsfile` |
| Framework debug surfaces | `/_debugbar/open`, `/_ignition/execute-solution`, `/_profiler`, `/__debug__`, `/telescope`, `/elmah.axd`, `/trace.axd` |
| Orchestration and message systems | `/flower/`, `/airflow/`, `/jenkins/script`, `/nacos/`, `/rancher/`, `/portainer/` |
| Path traversal canaries | `/etc/passwd`, `/proc/self/environ`, `/proc/self/cmdline` |
| High-signal ports | `21` FTP, `445` SMB, `2375` Docker, `6379` Redis, `9200` Elasticsearch, `27017` MongoDB, `6443` Kubernetes API, `10250` Kubelet |

## Contributing

Open a pull request that touches only the files in this directory (and, if relevant, the
counts table above). Keep additions evidence-driven, justify them briefly, and make sure the
file still passes the format rules: one entry per line, no comments or blank lines, unique
entries, tabs only in `ports-high-signal.txt`, and ports sorted numerically. Wordlists are
data reviewed under the same "safe, scoped, non-destructive" bar as check plugins.

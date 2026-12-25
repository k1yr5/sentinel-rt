# Security Policy

sentinel-rt is an autonomous security-assessment orchestrator: it reads a scope file, sends
read-only HTTP, DNS and TCP traffic to the hosts named there, and writes evidence-backed
reports. Two trust boundaries matter:

- the tool must never be talked into leaving scope, bypassing the authorization gate, or
  leaking operator secrets into artifacts;
- a finished run must be verifiable, so a report cannot be edited quietly after the fact.

This policy covers vulnerabilities in sentinel-rt itself. What the checks detect, and what
their findings do and do not prove, is documented in
[`docs/CHECK_REFERENCE.md`](docs/CHECK_REFERENCE.md).

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x (current release line) | Yes |
| Anything older than 0.1.0 | No |

Security fixes land on the latest release line. If you run from `main`, reproduce against the
latest commit before reporting.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a suspected vulnerability in
sentinel-rt.** The issue templates and pull request template are for check proposals, bugs and
documentation, not for exploits.

1. Report privately through GitHub's private vulnerability reporting: open the repository's
   **Security** tab and choose **Report a vulnerability**. If that option is not available to
   you, contact the maintainers privately through the contact details on the repository profile
   and ask for a secure channel.
2. Include the affected version or commit, the command, planner and scope file involved, a
   minimal reproduction that stays on loopback or documentation ranges (RFC 5737
   `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, or RFC 3849 `2001:db8::/32`), the impact
   you believe it has, and any fix you would suggest.
3. Give us a chance to ship a fix before public disclosure. We aim to acknowledge reports
   within 3 business days and give an initial assessment within 7 business days. We will keep
   you updated on progress and credit you in the advisory and changelog unless you ask us not
   to.

**Safe harbor.** We will not pursue or support legal action against researchers who act in
good faith, avoid privacy violations, data destruction and service interruption, and only test
against systems they own or have written permission to use. Testing sentinel-rt itself means
running it against your own loopback lab or your own documentation-range fixtures, not against
a third party.

## In scope: what we want to hear about

### Scope enforcement bypass

Scope checks live below the planner and are meant to hold no matter what a planner, check
plugin, redirect, DNS answer or target response asks for. Report any way to make sentinel-rt
send a DNS query, TCP connection, HTTP request or TLS handshake to a host or port the scope
file does not allow:

- a redirect to an unlisted host, port or scheme that gets contacted before it is refused;
- DNS rebinding or a second resolution that reaches an address the scope decision never
  approved;
- a hostname whose resolved addresses are only partly in scope, where the out-of-scope address
  is contacted anyway;
- an exclusion that loses to an allow rule (hostname, resolved IP, IP literal, CIDR or port);
- loopback (`127.0.0.1`, `::1`, `localhost`) being reached without appearing in `targets`;
- parser disagreements: userinfo in URLs, IPv6 brackets, IDN or trailing dots, decimal, octal
  or hex IP forms, ports smuggled in a `Host` header;
- any plugin or stage that opens its own socket or HTTP client instead of going through the
  shared `Requester`;
- HTTP methods outside the GET/HEAD/POST allowlist, or `max_bytes`, timeout, rate-limit,
  redirect-depth or `max_hosts` limits bypassed before traffic is sent.

### Authorization gate bypass

`sentinel run` must refuse a scope without a non-empty `authorized_by`, including under
`--dry-run`, before any run directory or socket exists. `sentinel scan` must still run through
the same scope and requester guards. A code path that skips either gate is a security bug.

### Lab binding

`sentinel lab up` starts a deliberately vulnerable server and must bind `127.0.0.1` only.
Report anything that makes the lab listen on a non-loopback interface, accept remote
connections, escape its state directory, or write outside the state directory
(`sentinel-rt-lab/` in the system temp directory, or `SENTINEL_LAB_STATE`). Never expose the
lab to a public or shared network yourself; the bundled TLS key under `examples/lab/certs/`
is a public demo key and must never be reused outside the lab.

### Evidence and integrity chain

`sentinel verify` recomputes SHA-256 and byte size for every artifact against `manifest.json`,
requires evidence entries to agree with hashed artifacts, and rejects missing, changed or
unlisted files. Report it if verify accepts a modified, missing or extra file; if a finding
can be marked `reproduced: true` without a fresh prove-stage request; if report or manifest
hashes can disagree with the captured bytes; or if run output can be written outside `--out`
through a hostile run ID, hostname or target string.

### Secrets and credentials

LLM provider settings and API keys come from the environment (see
[`extras/provider-setup.md`](extras/provider-setup.md)). Credentials for the opt-in
default-credential probe come from `--creds` and are sent only by that probe, to
`--creds-endpoint` on discovered in-scope web origins. Report it if API keys, `--creds`
values, `Authorization` headers or full response bodies end up in `report.md`, `report.json`,
`audit.*`, `manifest.json`, `evidence/`, stdout JSON or error messages beyond what the
documentation says will be written.

### Local code execution and injection

Target-controlled strings (hostnames, redirects, URLs, headers, banners, page titles) must
never reach a shell, `eval`, a template renderer or a SQL layer as code. Command injection,
path traversal, or HTML/script injection through those values is in scope.

### LLM planner

The optional `--planner llm` path must keep its strict response schema, one-repair limit and
logged fallback to the rule planner, and model output must never widen scope, pick a host or
method outside the allowlist, or skip the prove stage. Prompt injection that turns
target-controlled response content into planner actions outside those limits is in scope.

## Out of scope

- **Results produced by the checks themselves.** Missing headers, open ports, exposed paths,
  banners, CORS and default-credential findings against the lab or an authorized target are
  the product working as intended, not vulnerabilities. Inaccurate detections or false
  positives are ordinary bugs; open an issue with the bug report template.
- **The lab being vulnerable.** `examples/lab/server.py` is supposed to be misconfigured.
- **Forging a run you fully control.** `sentinel verify` proves integrity relative to
  `manifest.json`, not authenticity against someone who can rewrite both the artifacts and
  the manifest. Signed manifests are on the roadmap.
- **A hostile local operator.** Anyone who can edit the scope file, environment or installed
  package on the machine running sentinel-rt can do anything the tool can. Reports must cross
  a boundary the documentation promises to hold.
- **Third-party infrastructure and social engineering.** Missing hardening on services
  sentinel-rt does not control, and attempts to talk maintainers into out-of-scope help, are
  not security reports.

## Assumptions and limits of scope enforcement

The scope file is an engineering control, not legal authorization, and it relies on a few
stated assumptions:

- Loopback is never implicit; it must be listed in `targets`, directly, through a CIDR, or
  through a URL.
- DNS-based allow rules are decided on the addresses the resolver returns at decision time.
  The requester then connects to the authorized address it pinned, keeping the original
  hostname for the `Host` header and TLS SNI, so a later DNS answer cannot redirect that
  connection. This does not protect against a resolver that is already lying at decision time.
- Exclusions always win over allow rules, including hostname exclusions matching targets that
  resolve to the same IP.
- CIDR expansion is capped by `max_hosts` (default 256, max 65536) before any packet is sent.
- Responses are capped by `max_bytes` (default 131072); truncation is recorded and hashes cover
  the captured bytes.
- Only GET, HEAD and POST are sent. There is no exploitation, payload fuzzing, brute force,
  injection testing or file upload, and no UDP.
- `--dry-run` opens no sockets, performs no DNS lookup, makes no LLM call and writes no files.
- Refusals are recorded in `audit.json`, `audit.jsonl`, `report.json` and the report's "Scope
  enforcement & refused actions" section.

## Disclosure and credit

We aim to ship a fix before public disclosure and will credit reporters in the GitHub security
advisory and the changelog unless asked otherwise. If a report is declined as out of scope, we
will say why and point to the right channel, usually a normal issue.

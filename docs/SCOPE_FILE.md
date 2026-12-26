# Scope file reference

`sentinel-rt` has one non-negotiable input: a scope file. It is the written authorization for the assessment, the allowlist the scanner plans from, and the boundary every DNS lookup, TCP connect, HTTP request and TLS handshake is checked against. If the scope file is missing, empty or malformed, the run does not start. If an operation falls outside it, the operation is refused, logged and shown in the report.

Canonical format: JSON. A small YAML subset (flat `key: value` pairs plus block lists of scalars) is also accepted for convenience, but JSON is what the docs, examples and tests use.

---

## 1. Annotated `scope.json`

```jsonc
{
  // REQUIRED. Non-empty list of things you are authorized to test.
  // Accepted entry shapes:
  //   "staging.example.com"        hostname -> uses "ports" below
  //   "staging.example.com:8443"   hostname + one explicit port
  //   "10.20.0.0/24"               CIDR     -> expands to hosts, uses "ports"
  //   "203.0.113.10"               IPv4     -> uses "ports"
  //   "203.0.113.10:8080"          IPv4 + explicit port
  //   "[2001:db8::10]:8443"        IPv6 + explicit port
  //   "https://staging.example.com:8443/app"  URL -> pins host + port (8443, or the
  //                                            scheme default), probe path "/app";
  //                                            the scheme itself is a fingerprint hint
  "targets": [
    "http://127.0.0.1:8088"
  ],

  // Optional, default []. Same syntax as "targets". Exclusions always win.
  // A hostname here also blocks targets that resolve to the same IP address.
  "exclude": [],

  // Optional, default [80, 443]. Ports probed for hostname, IP and CIDR targets
  // that do not carry their own port. Integers 1-65535 only.
  "ports": [8088],

  // Optional, default 5.0. Global token-bucket rate in requests/operations per second.
  "rate_limit": 25,

  // Optional, default 4. Allowed range 1-64. Caps concurrent per-endpoint
  // discovery during recon; fingerprint, checks, prove and report run sequentially.
  "max_threads": 4,

  // Optional, default 5.0. Per-socket timeout in seconds (TLS protocol probes cap at 3s).
  "timeout": 5,

  // Optional, default 131072 (128 KiB). Response bodies are read up to this many
  // bytes plus one; larger bodies are flagged "truncated": true and hashed as stored.
  "max_bytes": 131072,

  // Optional, default 256. Upper bound on the number of hosts a CIDR target may
  // expand to (counted cumulatively across CIDR targets), before any network I/O.
  "max_hosts": 256,

  // REQUIRED by the authorization gate: name the person, team or engagement that
  // authorized this assessment. Empty or missing -> the run is refused.
  "authorized_by": "Sentinel-rt demo operator (local lab only)",

  // Optional. Free-form string or JSON object recorded verbatim in the report.
  "engagement": "Local deliberately-vulnerable lab - zero external traffic"
}
```

The same scope without annotations, ready to copy, is [`examples/scope.json`](../examples/scope.json).

### Field summary

| Field | Type | Default | Validation |
|---|---|---|---|
| `targets` | list of strings | required | Non-empty. Every entry must parse as host, `host:port`, IP, CIDR or `http(s)://` URL. |
| `exclude` | list of strings | `[]` | Same syntax as `targets`. `null` is treated as empty. |
| `ports` | list of integers | `[80, 443]` | Non-empty; each 1-65535; duplicates removed. Ignored for entries that carry their own port. |
| `rate_limit` | number > 0 | `5.0` | Requests/operations per second, enforced by a shared token bucket. |
| `max_threads` | integer | `4` | 1-64. Upper bound on concurrent per-endpoint discovery workers in the recon stage (used when a scope expands to more than one endpoint; later stages are sequential). |
| `timeout` | number > 0 | `5.0` | Seconds, per socket operation. |
| `max_bytes` | integer | `131072` | At least 256. Body cap per response. |
| `max_hosts` | integer | `256` | 1-65536. CIDR expansion cap. |
| `authorized_by` | string | `""` | Must be non-empty or `validate_for_run()` refuses the run. |
| `engagement` | string or object | `""` | Stored in scope metadata. |

Unknown extra keys are ignored today; they are not an error. Typos in the keys above are not caught by a schema validator, so if a limit does not seem to apply, check its spelling first.

### YAML-lite alternative

If the first non-whitespace character is not `{`, the file is parsed as a deliberately small YAML subset: top-level `key: value` lines, block lists of scalars (indented under the key or at column 0, the style PyYAML writes by default), inline JSON lists (`["a", "b"]`), `true`/`false`, numbers, `null`/`~`, and `#` comments. A leading `---` document marker is ignored. Nested objects are not supported. If you need `engagement` as an object, use JSON.

```yaml
# sentinel-rt scope (YAML-lite: flat keys and block lists only)
targets:
  - https://127.0.0.1:8443
ports:
  - 8443
rate_limit: 10
authorized_by: Platform team, change CHG-1042
```

---

## 2. Entry syntax in detail

| Entry | Example | What it authorizes |
|---|---|---|
| Hostname | `staging.example.com` | That hostname on each port in `ports`. Every resolved IP must be in scope. |
| Hostname + port | `staging.example.com:8443` | That hostname on port 8443 only. |
| IPv4 | `203.0.113.10` | That address on each port in `ports`. |
| IPv4 + port | `203.0.113.10:8080` | That address on port 8080 only. |
| IPv6 | `2001:db8::10` | That address on each port in `ports`. |
| IPv6 + port | `[2001:db8::10]:8443` | That address on port 8443 only. Brackets are required when a port follows. |
| CIDR | `10.20.0.0/24`, `2001:db8::/120` | Every host address in the network on each port in `ports`, subject to `max_hosts`. |
| URL | `https://staging.example.com:8443/app` | The URL's host and port (explicit, or 80/443 from the scheme). The path becomes the probe path for fingerprinting and header/path checks run on that origin. The scheme is carried as a hint for fingerprinting; the allow rule itself pins host and port. |

Rejected entries:

- URL schemes other than `http` and `https`.
- URLs containing `user:password@`.
- Hostnames containing spaces, slashes or control characters.
- Ports that are not integers in 1-65535.
- Empty strings.

Loopback (`127.0.0.1`, `::1`, `localhost`) is never allowed implicitly. It must be listed in `targets` like any other host. The demo lab works because `examples/scope.json` explicitly lists `http://127.0.0.1:8088`.

### How targets expand into endpoints

Before any network I/O, `Scope.endpoints()` turns `targets` into `(host, ports, scheme_hint, path)` records:

- A **URL** entry becomes one endpoint for its host on its port (scheme hint and path preserved).
- A **CIDR** entry is counted and expanded with `ipaddress` host semantics: for IPv4 networks shorter than `/31` the network and broadcast addresses are skipped; for IPv6 networks shorter than `/127` the subnet-router anycast address is skipped; `/31`, `/32`, `/127`, `/128` expand to all their addresses. If the cumulative CIDR host count exceeds `max_hosts`, loading the plan raises a `ScopeError` before a single packet is sent.
- A **host with an explicit port** uses that port only.
- Any other **host, IP or IPv6** entry uses the `ports` list.

`--dry-run` performs this expansion and prints the endpoint count without DNS or sockets, which makes it the fastest way to check what a CIDR really means.

---

## 3. How enforcement works (the hard boundary)

Scope checking is not a planner suggestion. The planner may only choose among stage names and focus hints that the engine has already approved, and the network layer does not expose a code path that bypasses `Scope.check_host()`.

For every DNS resolve, TCP connect, banner read, HTTP request, redirect hop, TLS handshake and TLS protocol probe, `Requester` calls `Scope.check_host(host, port)` first. That call:

1. **Normalises the host.** Lowercase, strips a trailing dot, strips IPv6 brackets and zone identifiers, and converts internationalised names to IDNA ASCII. `STAGING.Example.com.` and `staging.example.com` are the same rule target.
2. **Resolves the host** with `socket.getaddrinfo()` for the requested port and collects every unique address. Resolution failure is a refusal (`DNS resolution failed`), logged with `decision: "denied"`.
3. **Checks exclusions first.** For each exclusion rule whose port matches (or that has no port):
   - hostname exclusions match the target hostname exactly;
   - IP and CIDR exclusions match any resolved address;
   - a hostname exclusion that is not an IP literal is itself resolved and matched against the target's addresses, so excluding `localhost` also excludes `127.0.0.1` and `::1`.
   If any exclusion matches, the operation is refused with `exclusions always win`, even if an allow rule also matches.
4. **Requires every resolved address to be allowed.** Each address must match an allow rule on host equality or on IP equality / CIDR membership, and the rule's port must match (or be unrestricted). A hostname with one in-scope address and one out-of-scope address is refused outright. The reason names the offending address, for example `resolved address 10.0.0.7 is not covered by any allow rule for port 443`.
5. **Returns an `Authorization`** containing the host, port, resolved IP list and the allow rules that matched. The requester then connects to those already-authorized IP addresses (in resolver order), while keeping the original hostname in the HTTP `Host` header and the TLS SNI field. There is no second DNS lookup between validation and connect, which closes the DNS-rebinding window.

### Ports: what is enforced where

A bare hostname, IP or CIDR allow rule has no port restriction inside `check_host()`; the port scope comes from the endpoint plan, which only probes `ports` (or an entry's explicit port). Entries written as `host:port` or as a URL are stricter: their allow rule carries the port, so any operation on a different port is refused. If you need a strict port boundary for a host, write `host:port`.

### Exclusions win, with one nuance

Exclusion rules with a port apply to that port only. `"exclude": ["10.20.0.5:8080"]` blocks port 8080 on that address, not 8443. All other exclusion rules apply on every port. When a hostname exclusion cannot be resolved, only its literal hostname remains effective; the resolution failure does not widen scope.

### Redirects

Checks never follow redirects: a 301/302 is recorded as the observed response for that URL. The requester API supports bounded redirect following (`max_redirects`, default 3, opt-in per call via `follow_redirects=True`); when that mode is used, the `Location` target is resolved with `urljoin` and sent through the same `check_host()` gate before the next connection. A redirect to another host, another port or an excluded address is refused and audited, never silently followed. No shipped stage or plugin enables redirect following today.

### DNS pinning and TLS

- HTTP and HTTPS connections go through a connection class pinned to the authorized IP list. The socket is opened to one of those IPs; SNI and certificate inspection still use the logical hostname.
- TLS protocol probes (TLS 1.0-1.3) and certificate inspection share the same gate and connect to the same pinned addresses.
- Because the scanner is an application-level guard, not a firewall: a determined target can still influence where a redirect points (which is then refused), and nothing stops you from running with a scope file that over-authorizes you. Keep egress filtering as a second layer when testing production networks.

### What a refusal looks like

Every refusal raises `OutOfScopeError` with a reason, is written to `audit.jsonl` with `decision: "denied"`, `status: "refused"` and an `error` field, and increments the report's `summary.requests_denied`. Refused items also appear in `report.md` under **Scope enforcement & refused actions** and in `report.json` under `refused_attempts`. Inside stages, a refusal is contained: recon records it and moves on, checks skip the affected endpoint, and the proof stage marks that finding `reproduced: false` with the refusal text instead of crashing.

Example audit entry:

```json
{"seq": 14, "timestamp": "2026-12-25T03:42:56.233Z", "kind": "http", "method": "GET", "url": "https://169.254.169.254/latest/meta-data/", "host": "169.254.169.254", "port": 443, "decision": "denied", "status": "refused", "resolved_ip": null, "elapsed_ms": 0.41, "purpose": "prove:F-004", "error": "resolved address 169.254.169.254 is not covered by any allow rule for port 443", "redirected_from": null}
```

### Authorization gate

`sentinel run` calls `Scope.validate_for_run()` before it creates a run directory or a socket. The only check is that `authorized_by` is non-empty; the tool does not verify that the named party really authorized you. That is a deliberate design choice: the field is an attestation that travels with the run and appears in the report, not a substitute for a signed engagement letter.

---

## 4. Recipes

### Local lab (the 60-second demo)

```json
{
  "targets": ["http://127.0.0.1:8088"],
  "exclude": [],
  "ports": [8088],
  "rate_limit": 25,
  "timeout": 5,
  "authorized_by": "Sentinel-rt demo operator (local lab only)",
  "engagement": "Local deliberately-vulnerable lab"
}
```

With the optional TLS lab (`sentinel lab up --tls-port 8443`), add `"https://127.0.0.1:8443"` to `targets` and `8443` to `ports`.

### Staging web check

```json
{
  "targets": ["https://staging.example.com"],
  "exclude": ["https://staging.example.com:8443"],
  "ports": [443, 8443],
  "rate_limit": 5,
  "max_threads": 4,
  "timeout": 5,
  "authorized_by": "QA lead, release 2026.12 gate",
  "engagement": "Pre-deploy check, staging only"
}
```

### CIDR with a single excluded host

```json
{
  "targets": ["10.20.0.0/28"],
  "exclude": ["10.20.0.5"],
  "ports": [80, 443, 8080],
  "rate_limit": 3,
  "max_hosts": 64,
  "authorized_by": "Internal network team, ticket SEC-2211",
  "engagement": "Internal segment sweep"
}
```

`10.20.0.0/28` expands to 14 hosts (network `.0` and broadcast `.15` are skipped), then `10.20.0.5` is removed by the exclusion. If someone later widens the scope to `/16` without raising `max_hosts`, endpoint expansion stops with a `ScopeError` before any traffic is sent.

### What is intentionally out of scope for the scope file

There is no per-plugin toggle, no per-path allowlist, no header or method policy, no request-rate burst setting and no time-of-day window. `sentinel-rt` is a small, auditable tool: the scope file says **where** the scanner may talk, and the check plugins define **what** it asks. To narrow what runs, point it at a smaller target set or use a separate scope file per engagement.

---

## 5. Quick scan (`sentinel scan`) is still scope-enforced

`sentinel scan <target>` is a convenience wrapper. The target you type on the command line becomes an in-memory `Scope` with:

- `targets`: your target (or its hostname when `--ports` names a different port set),
- `exclude`: `[]`,
- `ports`: `--ports` or the target's explicit port or `80,443`,
- `rate_limit`: 25,
- `authorized_by`: `"CLI operator (quick scan target explicitly supplied)"`.

There is no scope file to review in that mode, and the report records `scope_file: null` and `"in-memory quick scan"`. For any engagement that needs an audit trail of authorization or exclusions, use `sentinel run --scope`.

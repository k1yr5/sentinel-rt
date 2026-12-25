# extras — Community & Content Pack for sentinel-rt

This directory holds optional, ready-to-use material that sits beside the tool: curated
wordlists, a polished report skeleton to compare generated output against, and a setup guide
for the optional LLM planner. Nothing here is imported by the package at runtime, so you can
copy, edit, or vendor any file without touching the core code.

## What is in here

| Path | What it is | Start here if… |
|---|---|---|
| [`wordlists/`](wordlists/) | Four curated plain-text lists (535 web paths, 379 admin/debug endpoints, 387 sensitive file names, 112 high-signal ports), their format documentation, and instructions for extending the structured wordlist | …you want broader path coverage than the 13 bundled `exposed-paths` entries, or you are planning recon and port triage |
| [`report-template.md`](report-template.md) | A complete, polished engagement-style pentest report skeleton (metadata, scope, executive summary, findings by severity, per-finding evidence tables, audit log, scope decisions, evidence integrity, planner trace, sign-off) filled with illustrative data, plus a mapping to the headings of sentinel-rt's generated `report.md` | …you are delivering sentinel-rt output to a client, reviewing what a complete evidence-backed report contains, or comparing generated output against a reference |
| [`provider-setup.md`](provider-setup.md) | Configuration guide for `--planner llm`: OpenAI-compatible endpoints (OpenAI, gateways, LM Studio, vLLM, llama.cpp), Anthropic, and local Ollama; env vars, model suggestions, fallback behavior, privacy notes, and troubleshooting | …you want model-written planner decisions, or you need to confirm that the default rule planner stays fully offline |

## Quick start

**Run a normal assessment with the offline rule planner** (no extras needed):

```bash
sentinel up                      # start the built-in localhost lab in another terminal
sentinel run --scope examples/scope.json --creds admin:admin
sentinel verify <run-id> --out runs
```

**Read a generated report next to the reference skeleton:**

1. Open `runs/<run-id>/report.md` and `extras/report-template.md` side by side.
2. Use Appendix F of `report-template.md` to map sections: `## Executive summary` ↔ section 2,
   `## Scope & authorization` ↔ section 1, `## Findings` with `### Critical (n)` ↔ section 4,
   `## Planner decisions`, `## Stage summary`, `## Scope enforcement & refused actions`,
   `## Audit log`, `## Evidence manifest`, and `## Methodology & limitations` ↔ the appendices.
3. When delivering to a client, keep `report.md`, `report.json`, `manifest.json`, and the
   `evidence/` directory together, run `sentinel verify`, and add the engagement-specific
   sections (client metadata, risk matrix, multi-request evidence tables, sign-off) from the
   skeleton around the generated findings.

**Widen path coverage.** In sentinel-rt v0.1.0 the bundled `exposed-paths` plugin reads a
structured JSON list at `sentinel/data/paths.json` (13 entries with titles, CVSS vectors,
body indicators, and remediation text). The lists in `extras/wordlists/` are the larger
plain-text superset for engagement-specific probing and for extending that JSON list in a
checkout or fork. `wordlists/README.md` shows the JSON schema and a worked conversion.

**Turn on the LLM planner** (optional):

```bash
export SENTINEL_LLM_PROVIDER=ollama
export SENTINEL_LLM_MODEL=qwen2.5:7b
sentinel run --scope examples/scope.json --planner llm
```

See `provider-setup.md` for OpenAI-compatible endpoints, Anthropic, timeouts, privacy notes,
and the automatic fallback to the rule planner.

## Design rules for everything in `extras/`

- **Safe and read-only.** Paths and endpoints in the wordlists are probe targets for `GET` /
  `HEAD` checks — no exploit payloads, no credential-guessing lists, no state-changing
  endpoints. Report templates show evidence, not exploitation.
- **Evidence-backed.** Every finding in the reference report carries the request, timestamp,
  response hash (SHA-256), status/size, artifact path, and remediation. Generated reports
  link one evidence JSON per finding with a SHA-256 in the manifest.
- **Honest about limits.** A scope file and the scope guard are guardrails, not a substitute
  for written authorization. Safe checks are non-destructive; the LLM planner is an untrusted
  advisor, not a security boundary; a clean check result does not prove absence of an issue.
- **No secrets, ever.** Do not put real credentials, API keys, tokens, `.env` bodies, or
  client data into wordlists, templates, examples, issues, or pull requests.

## Status and compatibility

The extras are maintained alongside sentinel-rt v0.1.0. Where this pack describes CLI
behavior, environment variables, or report headings, the package's `--help`, `README.md`, and
`docs/METHODOLOGY.md` are authoritative if they differ. If you add a capability that changes
the contract (for example a `--wordlist` override for `exposed-paths`), update the relevant
guide here in the same pull request.

## Contributing

- **Wordlists:** add entries that catch a real class of exposure, justify them briefly, keep
  the file format intact (one entry per line, no comments or blank lines, tabs only in
  `ports-high-signal.txt`, ports sorted ascending), and test against the local lab first.
- **Report template:** keep it consistent with the generated report's evidence model and
  Appendix F; if a new heading or artifact appears in `report.md`, add the mapping.
- **Provider setup:** verify new provider examples against a real endpoint, name the model
  IDs you tested, and keep keys out of every example.
- Use `.github/ISSUE_TEMPLATE/check_proposal.yml` to propose new checks, and see
  [`SECURITY.md`](../SECURITY.md) for how to report a vulnerability in sentinel-rt itself.

## Related documents

- [`../README.md`](../README.md) — install, quickstart, CLI reference, lab usage
- [`../docs/METHODOLOGY.md`](../docs/METHODOLOGY.md) — planner loop, stages, scope enforcement, evidence chain
- [`../docs/CHECK_REFERENCE.md`](../docs/CHECK_REFERENCE.md) — what each safe check does and does not prove
- [`../SECURITY.md`](../SECURITY.md) — testing the tool safely, lab binding, scope guardrails, vulnerability reporting
- [`../CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md) — community expectations

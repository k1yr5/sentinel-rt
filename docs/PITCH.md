# Pitch kit

Short copy for READMEs, launch posts, social cards and recordings. Everything here is meant to sit next to the brand assets in [`assets/`](../assets): `banner.svg` (1280×320), `social-preview.svg` (1280×640) and `logo.svg`.

**Hero tagline (canonical, used in the assets):** **Autonomous pentest agent with receipts.**

---

## 10 taglines

| # | Tagline | Best used for |
|---:|---|---|
| 1 | **Autonomous pentest agent with receipts.** | Canonical tagline: repo description, banner, end card. |
| 2 | It doesn't just find it. It proves it, hashes it, and hands you the receipt. | Launch post subtitle; explains the name in one line. |
| 3 | Scope in. Proof out. Verify it yourself. | README subhead; three-beat rhythm for slides. |
| 4 | Point it at a scope file. Leave with evidence, not opinions. | Developer/CI audience; pairs with the quickstart. |
| 5 | The pentest agent that shows its work. | Broadest, least technical framing; good for social bios. |
| 6 | Scan localhost in 60 seconds. Trust it because you can check it. | Demo posts and recordings; points at the built-in lab. |
| 7 | AI-optional autonomy. Always-on receipts. | For audiences wary of LLM-only security tools. |
| 8 | No scope, no scan. No proof, no finding. | Scope and evidence guarantees; policy/audit framing. |
| 9 | Eight safe checks, one hard scope boundary, zero dependencies, every finding proven. | Technical one-liner for Hacker News, lobste.rs, engineering chats. |
| 10 | Findings are claims. sentinel-rt turns them into receipts. | Positioning against scanners that only print alert lists. |

Usage notes:

- Keep #1 verbatim wherever the wordmark appears; it is the line on the banner, social card and end card.
- #2-#4 work as the first line of a post; #5-#8 work as a bio or section heading; #9-#10 work in technical threads where specifics beat adjectives.
- Avoid stacking two taglines in a row ("Autonomous pentest agent with receipts. It doesn't just find it…") — pick one per surface.

---

## 3 blurbs (each ≤ 280 characters)

### A. Launch / general — 265 characters

> sentinel-rt is an autonomous pentest agent with receipts. A scope file is a hard boundary, eight safe checks run locally with zero dependencies, every finding is re-proven on a fresh request, and the whole run is sealed by a SHA-256 manifest you can verify offline.

Use for: GitHub "About" extended copy, Show HN first comment, newsletter listings, launch posts.

### B. CI / pre-deploy — 271 characters

> Point sentinel-rt at staging before deploy. It enforces your scope file, runs safe checks, scores findings with CVSS v3.1, re-proves each one and seals the reports and evidence under a SHA-256 manifest. `sentinel verify` proves nothing changed. Python stdlib, no API key.

Use for: developer-tool directories, CI/CD roundups, Slack/Teams shares to platform or QA teams, README "Why" section.

### C. Demo / social — 261 characters

> Sixty seconds on localhost: start the bundled vulnerable lab, run one command, get 12 reproduced findings with CVSS scores and SHA-256 receipts, then watch `sentinel verify` catch a one-byte edit. Rule-based planner by default, LLM optional. Python stdlib only.

Use for: X/Twitter, Mastodon, Bluesky, LinkedIn, recording descriptions, awesome-list entries.

---

## One-liners by audience

| Audience | Line |
|---|---|
| Security engineer | "A fail-closed scope engine, eight non-destructive plugins, CVSS v3.1 base scores, fresh proof per finding and a SHA-256 manifest with an offline verifier — in pure Python stdlib." |
| Developer / platform team | "Drop it in CI before deploy: scope file in, verified Markdown + JSON report out, exit code from your own gate. No agent required." |
| Agent/AI-curious reader | "Rule planner by default; optional LLM planner whose entire output space is one schema-checked stage choice, logged in the report. The model never touches the target." |
| Open-source maintainer | "MIT, zero dependencies, runs against a bundled localhost lab in one command — clone, install, verify in under a minute." |

---

## Boilerplate (for the bottom of posts and READMEs)

> **sentinel-rt** is an autonomous pentest agent with receipts: a scope-enforced, evidence-backed security assessment tool for web and network posture. It is intended only for systems you own or are explicitly authorized to test. The bundled lab is deliberately vulnerable and bound to loopback. Licensed MIT.

---

## Do / don't

- **Do** lead with the receipt: re-proven findings, hashes, `sentinel verify`. That is the part nobody else in this space puts in one offline bundle.
- **Do** say what it is not: it is not an exploit framework and not a replacement for a full penetration test. The honesty is part of the pitch.
- **Don't** claim "AI-powered" as the headline; the LLM planner is optional and constrained by design. "AI-optional autonomy" is the accurate claim.
- **Don't** quote a score or finding count without the context: 12 findings is the bundled lab with `--creds admin:admin`; your target will differ.
- **Don't** put an unpinned install URL or an org-specific GitHub path in copy until the repository location is final; point people at the repo they are already reading.

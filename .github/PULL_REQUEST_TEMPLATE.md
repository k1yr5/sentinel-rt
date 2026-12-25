<!--
Thanks for contributing to sentinel-rt.
Keep pull requests focused on one change, fill in the sections that apply, and delete the ones that do not.
Security vulnerabilities in sentinel-rt itself must NOT be reported in a public pull request or issue — see SECURITY.md.
-->

## Summary

<!-- One or two sentences: what does this change and why? -->

## Related issue

<!-- e.g. Closes #12, Relates to #34. If there is no issue, say so and explain the motivation. -->

## Type of change

- [ ] Bug fix (non-breaking change that fixes an incorrect behavior)
- [ ] New safe check plugin or wordlist entry
- [ ] Feature / enhancement (non-breaking change that adds capability)
- [ ] Documentation, extras, or template update
- [ ] Refactor or internal cleanup (no intended behavior change)
- [ ] Breaking change (existing scope files, CLI usage, report schema, or evidence format change)

## What changed

<!--
Bullet list of the concrete changes. Mention user-visible behavior, new or changed files, and any CLI or JSON schema impact.
-->

-

## Safety, scope, and evidence checklist

- [ ] The change stays **safe and read-only by default**: no exploitation, payload fuzzing, credential brute force, state-changing requests, or denial-of-service behavior.
- [ ] All network traffic still goes through the scope-enforced requester; the scope guard is not weakened or bypassed, exclusions still win, and no new code path skips host/IP/port checks.
- [ ] Out-of-scope requests remain refused and logged; any new refusal path is covered by a test.
- [ ] Evidence capture is preserved: new findings include reproducible proof, a fresh `prove`-stage re-request, and a SHA-256-verifiable artifact or evidence JSON.
- [ ] No secrets, real credentials, API keys, client data, or live third-party targets appear in code, tests, fixtures, logs, or screenshots.
- [ ] The default planner remains the offline rule planner; any LLM-related change keeps the strict schema, one-repair limit, logged fallback to the rule planner, and never lets model output widen scope.
- [ ] No new runtime dependencies were added; everything still runs on the Python standard library. If a dependency is truly unavoidable, discuss it in an issue first and explain here.

## If this adds or changes a check plugin

<!-- Skip this section if it does not apply. -->

- **Plugin ID:**
- **What it detects / why it matters:**
- **Exact requests sent (methods, paths, count per endpoint):**
- **Why it is safe (read-only, bounded, no side effects):**
- **Detection logic and false-positive handling (soft-404s, redirects, generic shells):**
- **Evidence captured and how `prove` re-confirms it:**
- **CVSS v3.1 vector and score:**
- **Lab fixture / tests added:**
- [ ] `docs/CHECK_REFERENCE.md` is updated with what the check does, what it does not prove, and its limits.
- [ ] The plugin is registered in the plugin registry and listed by `sentinel checks`.

## Testing

<!--
Describe how you tested the change and paste the relevant output. Unit tests use the standard library:
    python -m unittest discover -s tests -v
For end-to-end changes, show a run against the built-in localhost lab (`sentinel up`, `sentinel run ...`, `sentinel verify ...`) and confirm `sentinel verify` still passes.
-->

- [ ] `python -m unittest discover -s tests` passes locally.
- [ ] Added or updated tests covering the new behavior, including at least one negative or regression case.
- [ ] Manually verified against the built-in localhost lab (or explained why the change cannot be exercised there).

## Documentation and extras

- [ ] User-facing docs (`README.md`, `docs/`, `examples/`) are updated for any CLI, scope-file, planner, or report behavior change.
- [ ] `extras/` (wordlists, report template, provider setup) is updated if the change affects what those guides describe.
- [ ] All new text is in English and follows the existing tone and structure.
- [ ] CHANGELOG.md has an entry under "Unreleased" for user-visible changes (maintainers may adjust wording).

## Breaking changes and compatibility

<!--
Does this change any existing scope file, CLI flag, environment variable, scope rule, evidence file layout, manifest format, or report field?
If yes, describe the migration path and update the docs.
-->

## Final checklist

- [ ] I read `CONTRIBUTING.md`, `SECURITY.md`, and `CODE_OF_CONDUCT.md`.
- [ ] My commits are scoped to this change and contain no unrelated edits or generated artifacts.
- [ ] I agree to license my contribution under the project's MIT License.

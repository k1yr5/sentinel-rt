# 45-second demo script

A tight recording script for the localhost showcase. Target length: **45 seconds**, 1280×720 or 1920×1080, one terminal window, no slides until the end card. Every command is real; nothing is mocked. Expected outputs in the shot list come from a reference run on the bundled lab (your run ID, timings and request count will differ slightly).

---

## Before you hit record

```bash
# 1. Clean slate — no old tamper dirs on screen
rm -rf /tmp/sentinel-tamper
# (keep or clear runs/ as you prefer; the script uses the newest run directory)

# 2. Make sure everything is installed and warm
sentinel --version                  # sentinel-rt 0.1.0
sentinel lab down                   # ensure no stale lab or port conflict
sentinel run --scope examples/scope.json --creds admin:admin --out runs/warmup >/dev/null
sentinel verify "$(ls -1t runs/warmup | head -n 1)" --out runs/warmup
rm -rf runs/warmup                  # clear the warm-up run so only the live run is in runs/

# 3. Terminal setup
#    - dark theme, font size 16-18, window 1280x720 or larger
#    - prompt shortened to something like  ~/sentinel-rt $
#    - notifications off, no other windows, no browser tabs
#    - enlarge window height so the summary + first ~6 findings are visible without scrolling
```

Optional: keep `assets/banner.svg` open as the end card (it is 1280×320) or drop it into the final 2 seconds of the edit. Don't put it at the start — open on the real terminal.

---

## Shot list

| Time | Picture | Type / action | Voiceover | On-screen caption (optional) |
|---|---|---|---|---|
| **0:00–0:05** | Terminal, dark. Cursor at prompt. | Type `sentinel --version` ↵ then `sentinel checks` ↵. Output lists 8 plugins. | "Most pentest agents ask you to trust their word. This one hands you receipts." | **sentinel-rt** · Autonomous pentest agent with receipts |
| **0:05–0:11** | Same terminal, output clears or scrolls. | Type `sentinel lab up` ↵. Output: `Lab started (pid …): http://127.0.0.1:8088` + the "Deliberately vulnerable, bound to 127.0.0.1 only" line. | "It ships with a deliberately broken localhost lab. One command, zero external traffic." | Built-in loopback lab |
| **0:11–0:21** | Terminal fills with the run output. Let the finding list and the four path lines land. Hold 2 seconds on the full list. | Type `sentinel run --scope examples/scope.json --creds admin:admin` ↵. Run completes in <1 s: `Findings: 12 | Critical 1, High 1, Medium 7, Low 3, None 0`, `Evidence: 12/12 reproduced`, then the 12 finding lines, then Report / JSON / Manifest / Verify paths. | "Point it at a scope file. It plans the stages, runs eight safe checks, re-proves every finding — twelve findings, every one reproduced, with CVSS scores, in under a second." | Scope enforced · 12/12 reproduced · CVSS v3.1 |
| **0:21–0:29** | Terminal, calmer. Show one finding's receipt as pretty JSON; highlight the `request_line`, `body_sha256`, `verification` and `"reproduced": true` lines. | Type: `RUN=$(ls -1t runs | head -n 1)` ↵ then `cat runs/$RUN/evidence/F-010.json` ↵ (F-010 is the Server banner finding in the reference run; any F-### works). | "Every finding has a receipt: the exact request, the response hash, and the rule that confirmed it on a fresh request." | evidence/F-010.json · SHA-256 · reproduced: true |
| **0:29–0:36** | Terminal. First the clean pass, then the failure in red. | Type `sentinel verify $RUN` ↵ → `OK: 18 artifacts verified against runs/<id>/manifest.json (run <id>).` Then, in the same beat: `cp -r runs/$RUN /tmp/sentinel-tamper && printf ' ' >> /tmp/sentinel-tamper/report.md && sentinel verify /tmp/sentinel-tamper` ↵ → `FAILED: 2 manifest issue(s) ... hash mismatch: report.md ... size mismatch`. | "One command re-hashes the report, the logs and every evidence file. Change a single byte, and verification fails." | `sentinel verify` · 18 artifacts · 1-byte tamper → FAILED |
| **0:36–0:41** | Terminal. | Type `sentinel lab down` ↵ → `Lab stopped.` Then pause. | "Scope enforced. Proof hashed. Reports you can verify offline." | Scope · Proof · Report |
| **0:41–0:45** | End card: `assets/banner.svg` (wordmark + tagline on dark) or `assets/social-preview.svg`. Optional small footer: `python 3.10+ · stdlib only · MIT licensed`. | Cut to end card; cursor hidden. | "sentinel-rt — autonomous pentest agent with receipts." | **sentinel-rt** · Autonomous pentest agent with receipts. |

**Word count:** the voiceover above is ~135 words, about 180 wpm — relaxed enough to breathe. If you speak faster, add half a second of silence after each command instead of adding words.

---

## One-block command sheet (for copy-paste while recording)

```bash
sentinel --version
sentinel checks
sentinel lab up
sentinel run --scope examples/scope.json --creds admin:admin
RUN=$(ls -1t runs | head -n 1)
cat runs/$RUN/evidence/F-010.json
sentinel verify $RUN
rm -rf /tmp/sentinel-tamper && cp -r runs/$RUN /tmp/sentinel-tamper && printf ' ' >> /tmp/sentinel-tamper/report.md
sentinel verify /tmp/sentinel-tamper || true
sentinel lab down
```

On Windows PowerShell the same flow works with `$RUN = (Get-ChildItem runs | Sort-Object LastWriteTime | Select-Object -Last 1).Name`, `Get-Content "runs\$RUN\evidence\F-010.json"` and `Copy-Item -Recurse`. Record on whichever shell you are fastest in; the demo script assumes a POSIX shell.

---

## Timing levers (if the take runs long)

- **Too long by 2-4 s:** skip `sentinel checks` at 0:00 and open on `sentinel --version` then `sentinel lab up`.
- **Too long by 5-7 s:** drop the tamper step; end the verify beat on `OK: 18 artifacts verified` and let the caption say "tamper → FAILED" only if you have footage. The clean verify is the must-have shot.
- **Too long by 8+ s:** pre-type `sentinel run --scope examples/scope.json --creds admin:admin` without pressing Enter, then start the 45 s clock and press Enter as your first action after the hook. Do not cut the evidence shot; it is the whole point.
- **Too fast / feels rushed:** lengthen the hold on the finding list at 0:11–0:21 by one second and trim the end card.

---

## Recording tips

- **Rehearse twice without recording.** The only risky beat is the finding-list-to-evidence transition; `RUN=$(ls -1t runs | head -n 1)` avoids typo-ing a timestamped run ID on camera.
- **Type, don't paste, the headline command.** Typing `sentinel run --scope examples/scope.json --creds admin:admin` is the most legible action in the video. Paste only the long tamper one-liner if you like.
- **Make the output readable.** The finding lines use two rows per finding; at 16-18 px in a 1280×720 window most of the list is visible. If your font is larger, scroll just enough to show the Critical/High/Medium block, not the whole list.
- **Highlight in the edit, not the terminal.** Add a soft box or arrow on `"reproduced": true`, `body_sha256`, and the `FAILED` lines in post. Keep the terminal itself uncluttered.
- **Clean the run list.** Every demo run creates a new `runs/<run-id>/`. Remove throwaway runs before recording so `ls -1t runs` is unambiguous.
- **Captions always on.** Most social views are muted. The on-screen captions in the shot list are written to be self-sufficient with the voiceover off.
- **End card source.** Use `assets/banner.svg` scaled into the 16:9 frame with a dark background, or `assets/social-preview.svg` for a full-frame card on a 16:9 canvas with letterboxing. Both already carry the wordmark and the tagline "Autonomous pentest agent with receipts."
- **Sound.** No music needed; a quiet room and a clean mic beat a track. If you add music, keep it under the voice at roughly −22 LUFS and let it rise only for the last 4 seconds.

---

## Alternate 30-second cut

If the platform rewards shorter: keep 0:00–0:05 (hook), 0:11–0:21 (run), 0:29–0:36 (verify clean only), and 0:36–0:45 (lab down + end card). Drop `sentinel checks`, the lab-up explanation shot and the tamper step; the story still lands — scope file in, twelve reproduced findings with hashes out, one command verifies it all.

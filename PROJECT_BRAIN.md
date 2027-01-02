# SolGuard Studio — Project Brain

Last verified: 2027-01-02T04:57Z · Agent-Grok. Slice: pitch slides 5 and 7 (`DEMO_DAY_DECK.html`, `tests/test_pitch.py`, `tests/test_deck.py`, pitch PNG aliases, `evidence/viewport-report.json` `deck_sha256`). Không sửa `index.html`, `README.md`, VSIX, `verify.sh`.

## Verified Features

- Studio **v2.0.1**, CLI **v2.0.0**, extension **v2.0.0**. Dual engine Rust `syn 2.0` + Python stdlib, 13 rules `SOL-001..SOL-013`. F1 92 ca **0.9882** (42/1/0/49). Idiomatic **1.0**. Sealevel **0.963** vs Auditware Radar **0.9286**. Rust speedup on the eight-repo slice **37.9x**.
- `GET /pitch` serves `demo_submission/DEMO_DAY_DECK.html`. Nav **Pitch Deck** is on `/` and `/inspector`.
- Deck `0c7dd2ad596fa15408828d0f01061ffa00ed01cb9b7d70a9ce6a1fa762ce86bb` (**39,657** bytes). Slide 7 Copy is `git clone … && python3 solguard_cli.py scan benchmark/cases/solguard_extended --fix-preview` (no Playwright, venv, Cargo, or `verify.sh` inside the copied command). Slide 5 tells VS Code users that Auto mode finds `solguard-ast` on `PATH`, `~/.cargo/bin`, or the workspace. It does not tell them to set `solguard.cliDir`. Slide 3 keeps the column `111-File Corpus Noise` plus 92-case total and median.
- [VERIFIED] 04:49Z `curl --compressed` `https://solguard.dtmino.com`: `/` `f183a9989375` 101046 B, `/inspector` `6e64f9f6` 29670 B (matches this tree), `/pitch` `b1a1f8d3bcd8` 39383 B, VSIX `abe9888f73ff` 57853 B. Health `gpu_triage.ready=true`, RTX 3060, `Qwen/Qwen2.5-Coder-3B-Instruct`, `$0.00`. `urllib` without `--compressed` adds a 367-byte Cloudflare beacon. Do not mark `matches_local: true` until `curl --compressed` bytes match.
- Local pins: `index.html` `ac0c1eefcc1511a1` 110079 B, `inspector.html` `6e64f9f62683117e`, VSIX `66f88c7edc5cc3bf` 67469 B.

## Canonical Patterns & Do-Not-Copy Legacy

- The 3-minute path is Python 3.11+ stdlib. `bash verify.sh` is the full gate, not the Copy button. Locked by `tests/test_pitch.py`.
- Rust in VS Code is optional and auto-discovered. `solguard.cliDir` is only an override for a custom checkout, not the Rust setup step. Do not put “point cliDir at a checkout” back on slides 5 or 7.
- Public benchmark column name is `111-File Corpus Noise`. 92-case F1 is **0.9882**, not `results.json` `overall.f1` (1.0). SOL-003 quick fix uses `ProgramError::ArithmeticOverflow`.
- No RFC 1918 addresses in `demo_submission/`. Use RFC 5737 or `127.0.0.1`.
- One PNG per state. `pitch-slide-*` / `screenshots/pitch-*` aliases must be byte-identical to `evidence/pitch-{name}-*.png`.
- `evidence/verify-clean.txt` is a historical green run. Current-tree SHA equality is opt-in via `SOLGUARD_VERIFY_CLEAN_CURRENT=1`. Do not make the default `verify.sh` require the log to already contain hashes of files edited after that run.
- Live route equality is opt-in via `SOLGUARD_CHECK_DEPLOYED=1`. The checked-in `evidence/public-routes.json` must keep real `curl --compressed` digests and `local_sha256` equal to the files on disk.
- `JUDGE_EXIT:1` in about one second is silent-auth `agy -p` when `SSH_CONNECTION` is missing.

## Known Limits

1. Live `https://solguard.dtmino.com/pitch` is still deck `b1a1f8d3bcd8`. Zone 2 must deploy deck `0c7dd2ad596f`, `index.html` `ac0c1eefcc15`, and VSIX `66f88c7edc5c` (67,469 bytes). This workspace has no deploy credentials and no `gh`.
2. Tab 5 in `index.html` still names `solguard.cliDir` as an optional custom-checkout override. That matches `vscode-extension/README.md`. Slides 5 and 7 no longer tell a new user to set it.
3. [VERIFIED] 05:02 UTC, Codex-2. Clean Git tree `d48f35f3` with deck `0c7dd2ad596f` passed `bash verify.sh` (rc=0, 92 cases, Chrome 159). The headless run skipped VS Code desktop, local GPU and the private corpus. A separate VS Code install with Xvfb and the public RTX 3060 endpoint passed 5/5 tests. `SOLGUARD_VERIFY_CLEAN_CURRENT=1 python3 -m unittest tests.test_evidence_hygiene -v` confirmed all four artifact hashes in the independent receipt for tree `d89e99da`.

## Exact Test Commands

```bash
python3 -m unittest tests.test_pitch tests.test_deck test_solguard_pitch.TestPitch.test_rendered_gallery tests.test_evidence_hygiene tests.test_readme_links tests.test_docs -v
# 2027-01-02T04:56Z: pitch 2 OK, deck 5 OK, rendered gallery OK, hygiene 5 OK, readme links 7 OK, docs 7 OK.

# Pitch slides 5, 7, and all-slides recaptured with system Google Chrome 159 on 1440x900 and 390x844.
# overflow_px=0, console/page errors=0. Aliases copied to evidence/pitch-slide-* and screenshots/pitch-*.
```

## Next

Zone 2 deploys `/`, `/pitch`, and the VSIX, then runs `SOLGUARD_CHECK_DEPLOYED=1 python3 -m unittest tests.test_readme_links.TestReadmeLinks.test_deployed_assets_match_checkout -v`. Refresh `evidence/public-routes.json` and the README deployment note with the measured results. The current HTTPS capture matches public commit `9cefa4e` for all four files. Only `/inspector` matches the candidate.

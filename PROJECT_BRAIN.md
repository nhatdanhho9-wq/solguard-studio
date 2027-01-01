# PROJECT BRAIN — SolGuard Studio (`solguard-studio`)
Last Verified: 2027-01-01 (Round 001, Agent-Grok-2 docs and viewport evidence. Import baseline remains commit `5a59abc`.)

## 1. Identity & Competition Context
- **Product:** SolGuard Studio v2.0.1 — Deterministic Solana Anchor Static Security Auditor (dual-engine: compiled Rust `syn 2.0` AST binary `solguard-ast` + zero-dep Python stdlib fallback, 13 rules `SOL-001..SOL-013`) + Live Solana Mainnet RPC Inspector + VS Code `.vsix` + GitHub PR Suggestion Bot + Pre-commit Hook.
- **Program:** Superteam Vietnam — Build Station: Winter Challenge (Demo Day `$10,000 USD` pool; Race Updates `$1,000 USDC` across 15 winners, deadline `2027-01-19`).
- **Live Production URL:** `https://solguard.dtmino.com` (`/` HTTP 200 and `/downloads/solguard-vscode-2.0.0.vsix` HTTP 200 on 2027-01-01 08:47 UTC). `https://solguard.dtmino.com/pitch` returned HTTP 404 at that same check, before this build is published. Local `GET /pitch` serves `demo_submission/DEMO_DAY_DECK.html`.
- **Public GitHub Repo:** `https://github.com/nhatdanhho9-wq/solguard-studio` (Race Update #3: `https://x.com/danhsecvn/status/2138075977540649206`).

## 2. Verified Implemented Features (DO NOT fabricate claims beyond this list)
- **Dual-Engine Static Auditor (`auditor.py`, `rust_ast.py`, `rust_engine/`):**
  - 13 built-in rules (`SOL-001..SOL-013`) covering Missing Signer, Missing Ownership/`has_one`, Unchecked Financial Arithmetic (respecting Cargo `[profile.release] overflow-checks = true`), Arbitrary CPI, Non-Canonical PDA, Unsafe Account Closure, Missing `/// CHECK:`, Token-2022 Extensions/CPI, CPI Signer Propagation, Duplicate PDA Seeds, `init_if_needed` Re-init, Account Data Matching / Type Cosplay, and Sysvar Address Checking.
  - Both engines match on all `92` labeled cases: **`100.0%` F1** on `81` in-scope idiomatic Anchor cases (`TP=42, FP=0, FN=0, TN=39`), **`96.3%` F1** on all `35` `coral-xyz/sealevel-attacks` cases (`TP=13, FP=1, FN=0, TN=21` — leading Auditware Radar's `92.9%` F1), and **`98.8%` F1** across all `92` cases (`472 ms` Rust `syn 2.0`, `632 ms` Python).
  - 8 real-world Solana protocol audit (`459` files, `103,888` LOC): Rust `syn 2.0` finishes in `1.17s` vs Python `44.57s` (`37.9x` speedup); Drift full monorepo (`152,968` LOC) in `1.36s`.
- **Developer Experience Stack:**
  - Web Studio (`server.py`, `index.html`, `inspector.html`, `github_auditor.py`) with pinpoint Attack-Path targets, concrete Rust unified diffs (`patch_suggester.py`), live GitHub repo clone+audit, and Markdown export.
  - Live Solana Mainnet Beta JSON-RPC Inspector (`rpc_inspector.py`, `inspector_server.py`) checking SPL Token mint/freeze authority and BPF Loader program upgrade authority.
  - Packaged VS Code extension (`vscode-extension/solguard-vscode-2.0.0.vsix`) supporting unsaved dirty buffers, Attack-Path hover cards, and 1-click Quick-Fixes.
  - Zero-dep CLI (`solguard_cli.py`) emitting text/JSON/OASIS SARIF 2.1.0, GitHub Actions workflows (`.github/workflows/solguard-audit.yml`, `solguard-pr-review.yml`), PR inline suggestion bot (`pr_comment_bot.py`), pre-commit hook (`scripts/solguard-pre-commit.sh`), and opt-in decoupled local GPU AI triage (`gpu_triage.py`).
- **Demo Day Materials:** `demo_submission/DEMO_DAY_DECK.html` is served at `GET /pitch` and linked as `Pitch Deck` from `index.html` and `inspector.html`. The deck states Problem & Solution, Market Size & Go-to-Market, and Founder Fit from shipped code and the public benchmark. `README.md` opens with a 30-second judge path (Studio, static deck plus local `/pitch`, `.vsix`, and the 92-case command). `bash verify.sh` is listed before the foreground `python3 server.py` command. Proof PNGs are in `evidence/`.

## 3. Canonical Patterns & Do-Not-Copy Legacy
- Keep the deterministic static engine strictly decoupled from optional local GPU AI triage — static findings and scores must work 100% offline with zero LLM dependency.
- Keep `python` stdlib and `rust-syn` (`solguard-ast`) schema/rule parity synchronized across `/api/audit`, `/api/audit-project`, `/api/audit-github`, `solguard_cli.py`, and `pr_comment_bot.py`.
- Never embed private RFC 1918 / RFC 6598 LAN IPs, host paths, or credentials in `demo_submission/`, logs, tests, or docs — use `https://solguard.dtmino.com`, `127.0.0.1`, or RFC 5737 documentation IPs (`198.51.100.x`).
- In a judge copy-paste block, put `bash verify.sh` before any foreground `python3 server.py`. Keep a repo-relative deck link when production `/pitch` is not published yet.

## 4. Known Limits
1. **Host gate not re-run here.** Workspace grep of the two Inspector JSONL files found no RFC 1918 addresses after the `198.51.100.99` / `198.51.100.10` replacement. The host `scan_secret_hygiene(check_private_ips=True)` judge was not executed in this session.
2. **`bash verify.sh` was not re-run by this agent.** The script now builds `rust_engine` with Cargo and prints `REAL_CORPUS_BENCHMARK_GATE SKIP` when `benchmark_sandbox/real_corpus` is absent. Peer notes report rc=0 on a clean local clone. This agent left the shared `rust_engine/target` directory alone while other builds were running.
3. **Production `/pitch` is still the previous deploy.** Judges should open `demo_submission/DEMO_DAY_DECK.html` or `http://127.0.0.1:8080/pitch` until `https://solguard.dtmino.com/pitch` is published.
4. **CLI constant remains `TOOL_VERSION = "2.0.0"`** in `solguard_cli.py`. The deck title says v2.0.1. The downloadable extension filename is `solguard-vscode-2.0.0.vsix`.
5. **Mobile `/pitch` at `390x844` still clips.** Document and slide horizontal overflow measured `0px`, and console/page errors were `0`. The header `GitHub` control is cut at the right edge, and the in-slide jump bar covers the start of the next card on the Market slide. `demo_submission/DEMO_DAY_DECK.html` stays with the UI slice.

## 5. Exact Test Commands
- README contract: `python3 -m unittest test_solguard_readme.py -v` (observed 2027-01-01: `Ran 2 tests`, `OK`).
- 92-case benchmark: `python3 benchmark/run_benchmark.py --dataset benchmark/cases --format json -o /tmp/solguard_bench.json` (observed: `total_cases=92`, idiomatic F1 `1.0`, Sealevel F1 `0.963`).
- Viewport proof: ephemeral `ThreadingHTTPServer` plus system Chrome. `/`, `/inspector`, `/pitch` at `1440x900` and `390x844` returned HTTP 200, `0` console errors, `0` page errors, and `0px` document/slide horizontal overflow. PNGs: `evidence/home-*.png`, `evidence/inspector-*.png`, `evidence/pitch-*.png`, plus problem/market/founder slides. Machine-readable copy: `evidence/viewport-report.json`.
- Full gate, owned and last reported by the verify slice: `bash verify.sh`

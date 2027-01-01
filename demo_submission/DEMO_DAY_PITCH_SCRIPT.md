# SolGuard Studio v2.0 — 3-Minute Demo Day Pitch Script
**Event:** Superteam Vietnam — Build Station: Winter Challenge Demo Day
**Target Length:** 3 minutes (180 seconds, ~400 words)

---

## 0:00 – 0:30 | Hook & Target User (30s)
> "Most Solana hacks aren't exotic zero-days—they're missing `Signer` checks, missing `has_one` constraints, unchecked arithmetic, or unsafe Token-2022 extensions.
>
> Small Solana and Anchor teams—especially hackathon builders and early-stage DeFi squads—don't have $30k to $100k for a traditional audit before shipping v1. And existing static analyzers require heavy C++ toolchains, Docker setups, or produce noisy reports developers ignore.
>
> We built **SolGuard Studio v2.0** so any Anchor team gets accurate, low-noise security feedback directly inside their daily workflow: VS Code, pre-commit hooks, GitHub PRs, and a live web studio."

## 0:30 – 1:15 | Live Demo Part 1: Accuracy & Attack-Path Studio (45s)
*[Screen: Live Web Studio on `:8080` — Vulnerable Vault & GitHub URL Auditor]*
> "Here is SolGuard Studio live. A developer can paste an Anchor file, drop in a multi-file workspace, or paste any public Solana GitHub URL.
>
> In milliseconds, our deterministic engine flags each vulnerability—say `SOL-001` missing signer verification or `SOL-003` unchecked compound arithmetic—and renders an **interactive Attack-Path card**: vulnerable instruction, missing Anchor constraint, exact 3-step exploit path, and a side-by-side Rust patch diff you can copy or apply in one click.
>
> And if a builder wants a deeper plain-English walkthrough, they can opt into our local **RTX 3060 GPU AI Triage** layer—running `Qwen2.5-Coder-3B-Instruct` at **$0 API cost**, completely decoupled from the deterministic static engine so there is zero hallucination in detection."

## 1:15 – 2:00 | Live Demo Part 2: Benchmarks & Real-World Validation (45s)
*[Screen: Benchmark Explorer + Real-World Audit Table]*
> "Kay challenged us on two things: accuracy over rule count, and honest head-to-head benchmarking against existing tools.
>
> We expanded our open benchmark from 44 to **92 labeled Anchor programs** and ran **6 real external tools** on the exact same dataset with every raw log saved: **Sec3 X-Ray**, **Auditware Radar**, **Solana Fender**, **Solsec**, **Anchor Sentinel**, and **cargo clippy**.
>
> Across all 81 idiomatic Anchor cases (covering all 11 Sealevel classes), both our compiled **Rust `syn 2.0` AST engine** and our zero-dep **Python fallback** (`SOL-001..013`) hit **100.0% Precision / 100.0% Recall (F1 100.0%)** in ~0.5s (up from **85.7%** in v1.0)—compared to **Auditware Radar (74.7% F1)**, **Solana Fender (65.9% F1)**, **Sec3 X-Ray (64.5% F1)**, **Solsec (50.7% F1)**, and **Anchor Sentinel (47.5% F1 across 92/92 via source-projected IDL 0.30; exits without `target/idl/*.json`)**. And we report honestly where external tools excel: on Coral's 35-program `sealevel-attacks` slice (including manual raw-`AccountInfo` `secure/` variants), both SolGuard engines lead at `96.3%` F1 (TP=13 FP=1 FN=0 TN=21) against Auditware Radar at `92.9%` F1 (TP=13 FP=2). Radar still ships 45 broader DeFi YAML templates.
>
> On 111 real production files (`Paxos` + `Midas`), SolGuard emits **4–6 findings** vs **70** for Auditware Radar (`5.82s`), **87** for Solsec, and **142** for Solana Fender—and across **8 public protocols (459 files, 103,888 LOC)** our compiled Rust `syn 2.0` 13-rule analyzer audits everything in **`1.17s`** (**`261` findings, `37.9x` faster** than Python's `308`). Release `overflow-checks = true` cleared `102` Rust / `78` Python `SOL-003` hits on Marinade, Raydium, and Midas. Orca keeps `SOL-003` (`overflow-checks = false`). Orca alerts fell from `284` to **`160` (`-43.7%`)** after the `SOL-008` error-enum + pinned CPI filters. Drift's entire 152,968 LOC monorepo audits in **`1.36s`** (`118` findings, `19` `SOL-003`)."

## 2:00 – 2:35 | Live Demo Part 3: 10x DX & Live Mainnet RPC Inspector (35s)
*[Screen: VS Code `.vsix` Quick-Fix + PR Bot + `/inspector` Mainnet PYUSD]*
> "Adoption has to be effortless. We ship:
> 1. A packaged **VS Code extension (`.vsix`)** with live squiggles, Attack-Path hovers, and one-click Rust quick-fixes.
> 2. A zero-dependency CLI with `--fix-preview`, OASIS SARIF 2.1.0, a one-command pre-commit hook, and a GitHub PR inline comment bot.
> 3. A **Live Mainnet Program & Token-2022 Authority Inspector** hitting real Solana JSON-RPC—here inspecting live **PYUSD** with all 8 active Token-2022 extensions and **Jupiter v6** upgrade authority."

## 2:35 – 3:00 | Close & Call to Action (25s)
> "SolGuard Studio is open-source, MIT-licensed, and verifiable end-to-end with one command (`bash verify.sh`).
>
> Our next step after Demo Day is onboarding 5–10 Superteam Vietnam and Solana builder teams onto our GitHub Action + VS Code `.vsix`, then broader DeFi oracle and rounding rules. Workspace `Cargo.toml` `[profile.release] overflow-checks` awareness, the `#[error_code]` enum filter, and imperative raw-`AccountInfo` guard tracing are already shipped.
>
> Thank you—happy to take technical questions!"

---

## Judge Q&A Cheat Sheet (Verified Facts Only)
- **Q: How does SolGuard compare to Sec3 X-Ray / Radar / Anchor Sentinel?**
  - Point directly to our measured 8-tool head-to-head table in `benchmark/external/EXTERNAL_COMPARISON.md` and the live Web Studio Benchmark Explorer (`92/92` cases + 111-file corpus executed with `93/93` raw logs per tool): on all 81 idiomatic Anchor cases, both SolGuard Rust `syn 2.0` (`472 ms`) and Python stdlib (`632 ms`) score **100.0% F1** across all 13 rules vs Auditware Radar (**74.7% F1**, `44.9s`), Solana Fender (**65.9% F1**), Sec3 X-Ray (**64.5% F1**, `100%` precision / `47.6%` recall), Solsec (**50.7% F1**), and Anchor Sentinel (**47.5% F1** across `92/92` via source-projected IDL 0.30; exits without `target/idl/*.json`). Be honest that on all 35 `sealevel-attacks` (incl. manual `secure/`), both SolGuard engines lead at `96.3%` F1 (TP=13 FP=1 FN=0 TN=21) and Radar is at `92.9%` F1 (TP=13 FP=2) with 45 broader DeFi templates, and Sec3 X-Ray runs LLVM-IR dataflow at `100%` idiomatic precision. On 111 real production files (`Paxos` + `Midas`), SolGuard emits **4–6 findings** vs **70** (Radar, `5.82s`), **87** (Solsec), and **142** (Fender). Sentinel's corpus count of **0 in 115 ms** is a `lib.rs`-only loader blind spot, not a clean audit. SolGuard itself needs no Docker stack and no `anchor build`.
- **Q: Why did Orca Whirlpools return 284 baseline findings?**
  - Be transparent: 196 of those 284 baseline findings were `SOL-008` matching `TransferHook` inside non-CPI declarations like `#[error_code]` enum variants (`errors.rs:128`), alongside 2 `SOL-004` hits on pinned `system_instruction` calls (`util/account.rs:24,36`). We immediately used that triage to ship `#[error_code]` enum filtering and pinned SPL/System CPI proofs in both Python and Rust `syn 2.0` (`solguard-ast`) — verified `0` findings on `orca/errors.rs`, dropping Orca from `284 -> 221` Python findings in `29722.47 ms` and **`160`** Rust `syn 2.0` findings in `468.71 ms` (`-43.7%` versus the 284 baseline), and auditing all 8 repos (`459` files, `103,888` LOC) end-to-end in `1.17s` (`261` Rust findings, `37.9x` faster than Python's `308`). Release `overflow-checks = true` then cleared `102` of those Rust `SOL-003` hits; Orca's explicit `overflow-checks = false` kept its `22`.
- **Q: Does AI touch your static findings?**
  - No. Detection is 100% deterministic static analysis. The local RTX 3060 `Qwen2.5-Coder-3B-Instruct` layer is strictly opt-in for plain-English exploit/fix triage at `$0` API cost.

# SolGuard Studio — Labeled Benchmark & Accuracy Report (`F06`)

## 0. Accuracy Counts and Wall-Clock Ledger (v2.0.1)

Confusion-matrix counts (TP/FP/FN/TN and F1) in this file match `benchmark/results.json`, `benchmark/external/external_comparison.json`, and the protocol snapshot in `demo_submission/real_world_audit_results.json`. Wall-clock milliseconds do not collapse to one figure. Each SolGuard time belongs to one engine, one corpus, and one saved run (§0.D).

### A. Labeled Benchmark Slices (92 Total Programs = 81 In-Scope Idiomatic + 11 Raw-`AccountInfo` Manual `secure/`)
| Benchmark Slice | Total Cases | TP | FP | FN | TN | Check (`TP+FP+FN+TN`) | Precision | Recall | F1 | Disclosure |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Full Public `coral-xyz/sealevel-attacks`** (incl. manual `secure/`) | **35** | 13 | **1** | 0 | 21 | **35/35** | 92.9% | 100.0% | **96.3%** (`26/27`) | External benchmark; 1 disclosed FP (`1-account-data-matching__secure`) intentionally preserved to avoid masking `2-owner-checks__insecure`. |
| **All Labeled Cases Combined** (`sealevel-attacks` + `solguard_extended` + `solguard_v2`) | **92** | 42 | **1** | 0 | 49 | **92/92** | 97.7% | 100.0% | **98.8%** (`84/85`) | Exact full-corpus matrix with the 1 disclosed FP retained. `solguard_extended` + `solguard_v2` (57 cases) are author-written regression suites; public evaluation should weight the 35-program external `sealevel-attacks` slice primary. |
| **In-Scope Idiomatic Anchor Slice** (excl. 11 raw-`AccountInfo` manual `secure/` programs) | **81** | 42 | **0** | 0 | 39 | **81/81** | 100.0% | 100.0% | **100.0%** | Idiomatic Anchor `Account<'info, T>` / `Signer` / `Program` slice only (`81` cases, NOT `92`). |

### B. Paired External Tool Comparison (5 Executed + 1 Blocked: Clippy) (Same 92/35 Programs — full logs in `benchmark/external/EXTERNAL_COMPARISON.md`)
| Tool (Real Binary Executed) | `sealevel-attacks` (35) F1 (TP/FP/FN/TN) | All 92 Cases F1 (TP/FP/FN/TN) | In-Scope Idiomatic (81) F1 | Total Time (92 cases) |
|---|---|---|---|---:|
| **SolGuard v2.0 (Rust `syn 2.0` AST)** | **96.3%** (13/1/0/21) | **98.8%** (42/1/0/49) | **100.0%** (42/0/0/39) | `471.99 ms` (median `4.97 ms`) |
| **SolGuard v2.0 (Python Stdlib)** | **96.3%** (13/1/0/21) | **98.8%** (42/1/0/49) | **100.0%** (42/0/0/39) | `632.17 ms` (median `6.52 ms`) |
| **Auditware Radar (`3439053`)** | **92.9%** (13/2/0/20) | **72.9%** (31/12/11/38) | **74.7%** (31/10/11/29) | `44,930.4 ms` |
| **Solana Fender (`0.5.4`)** | **63.4%** (13/15/0/7) | **60.6%** (30/27/12/23) | **65.9%** (30/19/12/20) | `1,953.4 ms` |
| **Sec3 X-Ray (`v0.0.6`)** | **60.9%** (7/3/6/19) | **61.5%** (20/3/22/47) | **64.5%** (20/0/22/39) | `82,217.8 ms` |
| **Solsec (`0.2.1`)** | **60.6%** (10/10/3/12) | **45.6%** (18/19/24/31) | **50.7%** (18/11/24/28) | `4,729.3 ms` |
| **Anchor Sentinel (`0.5.0`)** | **56.4%** (11/15/2/7) | **42.7%** (19/28/23/22) | **47.5%** (19/19/23/20) | `10,142.1 ms` |
| **Rust `cargo clippy` (`0.1.101`)** | Blocked (0/35) | Blocked (0/92) | Blocked | `21,817.8 ms` (`anchor-lang` missing) |

SolGuard cells in `Total Time (92 cases)` are the `external-paired` run in §0.D. The other tools in that column are the same paired run, rounded to 0.1 ms.

### C. Authoritative Real-World Protocol Snapshot (Supersedes Pre-Filter Intermediate Counts `386/363`)
- **Pinned Revision Snapshot (`demo_submission/real_world_audit_results.json`, `2026-12-30 02:30:47 +07`):** **8 production Solana repos, `459` `.rs` files, `103,888` LOC**.
- **Paired Totals & Speedup:** Pure Python Stdlib = **`308` findings in `44,574.89 ms` (44.57 s)** vs Compiled Rust `syn 2.0` (`solguard-ast`) = **`261` findings in `1,174.92 ms` (1.17 s)** -> exact **`37.9x` paired end-to-end speedup** (`44,574.89 / 1,174.92`).
- **Honest Python-vs-Rust Divergence Disclosure:** Both engines agree `92/92` on labeled cases, but diverge by `47` net findings on large real-world repos (`Orca`: `221` Python vs `160` Rust because Rust `syn 2.0` AST skips `#[error_code]` enum variants more accurately; `Marinade`: `44` Python vs `56` Rust because AST resolves multi-line struct/arithmetic blocks regex heuristics miss). All raw counts on mature protocols require line-level triage (see `demo_submission/REAL_WORLD_AUDIT_REPORT.md`).

### D. Wall-clock ledger

Accuracy F1 in §0.A–C is stable across these runs. Wall-clock is not. `benchmark/results.json` is the later Python-only harness (`auditor.py`, engine `python-stdlib`). `benchmark/external/external_comparison.json` is the earlier paired run. Do not average them.

| Run | Source | generated_at | Engine | Corpus | Elapsed ms | Findings |
|---|---|---|---|---|---:|---|
| `external-paired` | `benchmark/external/external_comparison.json` | `2026-12-30 02:16:59 +07` | `solguard-rust-ast` | `labeled-92` | 471.99 | n/a |
| `external-paired` | `benchmark/external/external_comparison.json` | `2026-12-30 02:16:59 +07` | `solguard-rust-ast` | `real-corpus-111` | 146.96 | 6 (SOL-003:3, SOL-008:2, SOL-009:1) |
| `external-paired` | `benchmark/external/external_comparison.json` | `2026-12-30 02:16:59 +07` | `solguard` | `labeled-92` | 632.17 | n/a |
| `external-paired` | `benchmark/external/external_comparison.json` | `2026-12-30 02:16:59 +07` | `solguard` | `real-corpus-111` | 1825.49 | 4 (SOL-003:1, SOL-008:2, SOL-009:1) |
| `python-labeled-rerun` | `benchmark/results.json` | `2026-12-30 02:27:36 +07` | `python-stdlib` | `labeled-92` | 561.38 | n/a |
| `python-labeled-rerun` | `benchmark/results.json` | `2026-12-30 02:27:36 +07` | `python-stdlib` | `real-corpus-111` | 1722.67 | 4 (SOL-003:1, SOL-008:2, SOL-009:1) |

The `external-paired` labeled medians are `4.97 ms` (Rust `solguard-rust-ast`) and `6.52 ms` (Python `solguard`). README, the pitch deck, and Studio Tab 3 round that run's 111-file corpus: Python `1825.49 ms` displays as `1.83s` (4 findings) and Rust `146.96 ms` displays as `147 ms` (6 findings). Those surfaces do not use the later `python-labeled-rerun` wall clock.

---

Case matrix below: `92` labeled programs (`coral-xyz/sealevel-attacks` + `solguard_extended` + `solguard_v2`). Confusion counts match `benchmark/results.json` (`generated_at` `2026-12-30 02:27:36 +07`). Wall-clock for that Python pass is the `python-labeled-rerun` row in §0.D.

## 1. Executive Summary (Measured Truth — Zero Fabricated Numbers)

Labeled 92-case wall clock, by run: Python `python-labeled-rerun` `561.38 ms` (`benchmark/results.json`, `2026-12-30 02:27:36 +07`); external paired Python `632.17 ms` and Rust `solguard-rust-ast` `471.99 ms` (`external_comparison.json`, `2026-12-30 02:16:59 +07`). The confusion counts in the table are the same on both runs.

| Benchmark Slice | TP | FP | FN | TN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|---:|
| **In-Scope Rules (`SOL-001..013`, Anchor Idiomatic)** | 42 | 0 | 0 | 39 | 100.0% | 100.0% | 100.0% |
| **In-Scope Rules (incl. Raw-`AccountInfo` Manual `secure/` Variants)** | 42 | 1 | 0 | 49 | 97.7% | 100.0% | 98.8% |
| **Full `coral-xyz/sealevel-attacks` (All 11 Classes / 35 Programs)** | 13 | 1 | 0 | 21 | 92.9% | 100.0% | 96.3% |
| **Rule-Level Micro Overall (`SOL-001..013` In-Scope Idiomatic)** | 42 | 0 | 0 | — | 100.0% | 100.0% | 100.0% |

- **111-file private corpus (`benchmark_sandbox/real_corpus`, `9768` LOC):** Python findings stay **4** on both saved runs (`SOL-003`: 1, `SOL-008`: 2, `SOL-009`: 1; down from `48` before F05 precision hardening; gate is `<= 8`). External Python wall clock is `1825.49 ms`. The later Python `benchmark/results.json` wall clock is `1722.67 ms`. External Rust `syn 2.0` wall clock is `146.96 ms` with **6** findings (`SOL-003`: 3, `SOL-008`: 2, `SOL-009`: 1). README and the pitch round the external pair to `1.83s` and `147 ms`. See §0.D. Do not quote one corpus millisecond.

## 2. Per-Rule Accuracy (`SOL-001..SOL-013`, In-Scope Idiomatic Cases)

| Rule | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `SOL-001` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-002` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-003` | 6 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-004` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-005` | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-006` | 5 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-007` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-008` | 2 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-009` | 3 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-010` | 4 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-011` | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-012` | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| `SOL-013` | 1 | 0 | 0 | 100.0% | 100.0% | 100.0% |

## 3. External Security Tool Comparison (Measured Head-to-Head on Exact Same 92 Cases)

> Full case-by-case matrix, DX friction audit, and raw per-tool execution logs: [`benchmark/external/EXTERNAL_COMPARISON.md`](external/EXTERNAL_COMPARISON.md).

| Tool | Category | Precision (In-Scope Idiomatic) | Recall (In-Scope Idiomatic) | F1 | Setup Effort | Measured Status / Notes |
|---|---|---:|---:|---:|---|---|
| **SolGuard v2.0 (Rust syn AST) (v2.0.0 (syn 2.0, 13 rules))** | Compiled Rust syn 2.0 AST Analyzer (SOL-001..SOL-013, unified diffs, AccountGraph, SARIF 2.1.0) | 100.0% | 100.0% | 100.0% | Single compiled native binary (`solguard-ast`, zero runtime deps; auto-used with Python fallback) | Measured live on 92/92 cases in 471.99 ms (all-idiomatic F1=100.0%; real_corpus: 6 findings) |
| **SolGuard v2.0 (Python Stdlib) (v2.0.0 (13 rules))** | Pure-Stdlib Python Anchor AST Analyzer (SOL-001..SOL-013 zero-dep fallback) | 100.0% | 100.0% | 100.0% | Zero deps (Python 3 stdlib; scans single .rs or full workspace instantly) | Measured live on 92/92 cases in 632.17 ms (all-idiomatic F1=100.0%; real_corpus: 4 findings) |
| **Sec3 X-Ray (v0.0.6)** | C++ / LLVM-IR Pointer & Dataflow Analyzer (18 SVE rules in v0.0.6 OSS) | 100.0% | 47.6% | 64.5% | 20 MB prebuilt x86_64 tarball + libomp.so; requires Cargo.toml/Xargo.toml in target dir | Measured live on 92/92 cases in 82217.76 ms (all-idiomatic F1=64.5%; real_corpus: blocked (rc=0 (no Cargo.toml or build failure))) |
| **Auditware Radar (3439053)** | Rust syn 2.0 (PyO3 rust_syn.so) + Python DSL Engine (45 Rust/Anchor YAML templates) | 75.6% | 73.8% | 74.7% | Upstream CLI requires Docker Compose stack (Django + Postgres + RabbitMQ + Celery); native execution requires compiling PyO3 rust_syn.so | Measured live on 92/92 cases in 44930.44 ms (all-idiomatic F1=74.7%; real_corpus: 70 findings) |
| **Solana Fender (solana_fender 0.5.4)** | Rust syn 2.0 + anchor-syn AST Analyzer (19 Sealevel/Anchor analyzers) | 61.2% | 71.4% | 65.9% | Requires Rust >= 1.85 (`cargo build --release`, edition2024 deps) | Measured live on 92/92 cases in 1953.37 ms (all-idiomatic F1=65.9%; real_corpus: 142 findings) |
| **Solsec (solsec 0.2.1)** | Rust Regex/Pattern Static Analyzer + Fuzzing CLI | 62.1% | 42.9% | 50.7% | Requires Rust >= 1.85 (`cargo build --release`) | Measured live on 92/92 cases in 4729.28 ms (all-idiomatic F1=50.7%; real_corpus: 87 findings) |
| **Anchor Sentinel (sentinel 0.5.0)** | Rust Anchor IDL + syn AST Analyzer (14 rules) | 50.0% | 45.2% | 47.5% | Requires Rust >= 1.85 and an Anchor IDL. The tool itself still exits without target/idl/*.json. This harness projects each #[derive(Accounts)] struct into IDL 0.30 (account name, signer, mut only) so the labeled snippets, which are not anchor-buildable, can be measured. That projection is not an official anchor build IDL. | Measured live on 92/92 cases in 10142.11 ms (all-idiomatic F1=47.5%; real_corpus: 0 findings) |
| **Rust cargo clippy (clippy 0.1.101 (4fe83d837d 2026-12-22))** | Rustc Compiler Linter (general Rust lints; 0 Solana/Anchor account-validation rules) | N/A (Blocked) | N/A (Blocked) | N/A (Blocked) | Requires full `Cargo.toml` + `anchor-lang`/`solana-program` crate graph (~300 crates) compiled via rustc; zero Anchor security lints | Blocked (0/92 runnable): error: no matching package named `anchor-lang` found |

## 4. Honest Failure Analysis (Real Bugs Found & Remaining Gaps)

1. **Real AST Bug Caught & Fixed by This Benchmark:** Initial dry-run against `coral-xyz/sealevel-attacks` revealed that `rust_ast.py` previously required `pub` visibility on `#[derive(Accounts)]` fields, silently missing non-`pub` Anchor fields (`authority: AccountInfo<'info>`) across `0-signer-authorization`, `1-account-data-matching`, `2-owner-checks`, `3-type-cosplay`, and `5-arbitrary-cpi`. Fixed in `rust_ast.py`. Corpus finding counts stay in §0.D and `BENCHMARK_REPORT.md`, one row per saved run.
2. **Manual `secure/` proofs (measured):** Coral's `secure/` examples keep raw `AccountInfo` and check the invariant in the instruction body. SolGuard treats a field as proven for a complete check: `accounts.<field>.is_signer`, an `spl` `unpack` plus `accounts.<field>.owner`, a Borsh `try_from_slice` plus `discriminant`/`discriminator`/`is_initialized`, a `key`/`require_eq!` compare to `::ID` or `sysvar::`, a lamport-sink write, a `CLOSED_ACCOUNT_DISCRIMINATOR` compare on data borrowed from that field, or accounts that are only metas of an SPL instruction whose program id is pinned to `::ID` / a typed `Program` before `invoke` (and whose data is not read in the handler). A program-owner compare alone does not clear type-cosplay. A later `ix.program_id =` drops the pin. One `secure/` case stays a false positive: `1-account-data-matching__secure` matches unpacked token data owner, not `spl_token::ID`. That body is the vulnerable twin of `2-owner-checks__insecure`, so clearing it would hide a real missing owner check.
3. **v1.1 accuracy pass (measured, not claimed):** `SOL-003` now matches compound `+=`/`-=`/`*=`/`/=` on financial state. `SOL-002` treats Anchor `close = ...` as a real constraint. `SOL-007` does not flag the lamport sink named by that `close`. `SOL-006` still flags manual lamport zeroing when `CLOSED_ACCOUNT_DISCRIMINATOR` is written but the program has no `discriminator != CLOSED_ACCOUNT_DISCRIMINATOR` force-defund guard (`9-closing-accounts/insecure-still-still`); the secure twin keeps the guard and is not flagged `SOL-006`. `SOL-010` flags `with_signer` seed lists that use `.mint.as_ref()` without a unique authority or withdraw-destination key (`8-pda-sharing/insecure`).
4. **Sealevel classes now in the Python catalog (measured):** `SOL-011` flags two mutable accounts of the same custom type with no `key() !=` / `require_keys_neq!` / early-return alias guard (`6-duplicate-mutable-accounts/insecure`). `SOL-012` flags raw Borsh writes and custom `init_if_needed` accounts unless the handler rejects initialized state before writing. The adapted `4-initialization__secure` now rejects a true discriminator. The earlier inverted branch remains a failing control in the regression suite. External tool measurements predate this correction. `SOL-013` flags a sysvar-named raw `AccountInfo` with no `Sysvar<'info, T>`, `address`, or `sysvar::<name>::ID` check (`10-sysvar-address-checking/insecure`). The idiomatic `recommended/` twins and the guarded `secure/` twins do not raise these rules. Full `sealevel-attacks` (35 programs, including manual `secure/`) is scored in `benchmark/external/EXTERNAL_COMPARISON.md`.

## 5. Full Case-by-Case Breakdown

| Case ID | Suite | Vuln? | In-Scope? | Expected | Detected | Score | Status |
|---|---|---:|---:|---|---|---:|---|
| `0-signer-authorization__insecure` | sealevel_attacks | Yes | Yes | SOL-001 | SOL-001, SOL-007 | 62 | `TP` |
| `0-signer-authorization__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `0-signer-authorization__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `1-account-data-matching__insecure` | sealevel_attacks | Yes | Yes | SOL-007 | SOL-007 | 90 | `TP` |
| `1-account-data-matching__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `1-account-data-matching__secure` | sealevel_attacks | No | Yes | — | SOL-007 | 90 | `FP` |
| `10-sysvar-address-checking__insecure` | sealevel_attacks | Yes | Yes | SOL-013 | SOL-007, SOL-013 | 72 | `TP` |
| `10-sysvar-address-checking__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `10-sysvar-address-checking__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `2-owner-checks__insecure` | sealevel_attacks | Yes | Yes | SOL-007 | SOL-007 | 90 | `TP` |
| `2-owner-checks__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `2-owner-checks__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `3-type-cosplay__insecure` | sealevel_attacks | Yes | Yes | SOL-007 | SOL-007 | 90 | `TP` |
| `3-type-cosplay__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `3-type-cosplay__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `4-initialization__insecure` | sealevel_attacks | Yes | Yes | SOL-012 | SOL-007, SOL-012 | 62 | `TP` |
| `4-initialization__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `4-initialization__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `5-arbitrary-cpi__insecure` | sealevel_attacks | Yes | Yes | SOL-004 | SOL-001, SOL-004, SOL-007 | 0 | `TP` |
| `5-arbitrary-cpi__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `5-arbitrary-cpi__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `6-duplicate-mutable-accounts__insecure` | sealevel_attacks | Yes | Yes | SOL-011 | SOL-011 | 82 | `TP` |
| `6-duplicate-mutable-accounts__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `6-duplicate-mutable-accounts__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `7-bump-seed-canonicalization__insecure` | sealevel_attacks | Yes | Yes | SOL-005 | SOL-005 | 82 | `TP` |
| `7-bump-seed-canonicalization__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `7-bump-seed-canonicalization__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `8-pda-sharing__insecure` | sealevel_attacks | Yes | Yes | SOL-010 | SOL-010 | 82 | `TP` |
| `8-pda-sharing__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `8-pda-sharing__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `9-closing-accounts__insecure` | sealevel_attacks | Yes | Yes | SOL-006 | SOL-006 | 90 | `TP` |
| `9-closing-accounts__insecure-still` | sealevel_attacks | Yes | Yes | SOL-006 | SOL-006 | 90 | `TP` |
| `9-closing-accounts__insecure-still-still` | sealevel_attacks | Yes | Yes | SOL-006 | SOL-006 | 90 | `TP` |
| `9-closing-accounts__recommended` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `9-closing-accounts__secure` | sealevel_attacks | No | Yes | — | — | 100 | `TN` |
| `sol001_explicit_signer_attr__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol001_has_one_signer_bypass__insecure` | solguard_extended | Yes | Yes | SOL-001 | SOL-001 | 72 | `TP` |
| `sol001_signer_option_and_lookup__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol001_unchecked_admin_init__insecure` | solguard_extended | Yes | Yes | SOL-001 | SOL-001 | 72 | `TP` |
| `sol002_address_constraint_binding__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol002_close_with_has_one__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol002_inequality_constraint_trap__insecure` | solguard_extended | Yes | Yes | SOL-002 | SOL-002 | 72 | `TP` |
| `sol002_missing_has_one__insecure` | solguard_extended | Yes | Yes | SOL-002 | SOL-002 | 72 | `TP` |
| `sol002_missing_has_one__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol002_sibling_rbac_pda__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol002_unconstrained_config_update__insecure` | solguard_extended | Yes | Yes | SOL-002 | SOL-002 | 72 | `TP` |
| `sol002_unconstrained_escrow_mut__insecure` | solguard_extended | Yes | Yes | SOL-002 | SOL-002 | 72 | `TP` |
| `sol003_checked_saturating_and_loop__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol003_staking_reward_mul__insecure` | solguard_extended | Yes | Yes | SOL-003 | SOL-003 | 82 | `TP` |
| `sol003_supply_add_assign__insecure` | solguard_extended | Yes | Yes | SOL-003 | SOL-003 | 82 | `TP` |
| `sol003_unchecked_arithmetic__insecure` | solguard_extended | Yes | Yes | SOL-003 | SOL-003 | 82 | `TP` |
| `sol003_unchecked_arithmetic__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol004_mutated_spl_ix_program_id__insecure` | solguard_extended | Yes | Yes | SOL-004 | SOL-004 | 82 | `TP` |
| `sol004_typed_spl_invoke_signed__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol004_untyped_dex_cpi__insecure` | solguard_extended | Yes | Yes | SOL-004 | SOL-004 | 64 | `TP` |
| `sol005_find_program_address__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol005_user_bump_create_pda__insecure` | solguard_extended | Yes | Yes | SOL-005 | SOL-005 | 82 | `TP` |
| `sol006_modern_assign_realloc_close__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol006_realloc_only_no_assign__insecure` | solguard_extended | Yes | Yes | SOL-006 | SOL-006 | 90 | `TP` |
| `sol007_double_slash_comment_trap__insecure` | solguard_extended | Yes | Yes | SOL-007 | SOL-007 | 90 | `TP` |
| `sol007_multiline_doc_check__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol008_token2022_permanent_delegate__insecure` | solguard_extended | Yes | Yes | SOL-008 | SOL-008 | 82 | `TP` |
| `sol008_token2022_permanent_delegate__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol008_token_interface_validated_hook__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol008_transfer_hook_unvalidated_cpi__insecure` | solguard_extended | Yes | Yes | SOL-008 | SOL-008 | 64 | `TP` |
| `sol009_canonical_pda_helper_cpi__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol009_cpi_signer_propagation__insecure` | solguard_extended | Yes | Yes | SOL-009 | SOL-009 | 82 | `TP` |
| `sol009_helper_untyped_cpi_target__insecure` | solguard_extended | Yes | Yes | SOL-009 | SOL-009 | 82 | `TP` |
| `sol010_distinct_singleton_pdas__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol010_duplicate_unscoped_pda_seeds__insecure` | solguard_extended | Yes | Yes | SOL-010 | SOL-010 | 82 | `TP` |
| `sol010_pda_missing_bump__insecure` | solguard_extended | Yes | Yes | SOL-010 | SOL-010 | 82 | `TP` |
| `sol010_pda_missing_bump__secure` | solguard_extended | No | Yes | — | — | 100 | `TN` |
| `sol001_typed_signer__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol001_unchecked_authority__insecure` | solguard_v2 | Yes | Yes | SOL-001 | SOL-001, SOL-007 | 62 | `TP` |
| `sol002_anchor_close_accountinfo__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol002_anchor_close_signer__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol003_comment_and_string_trap__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol003_compound_add__insecure` | solguard_v2 | Yes | Yes | SOL-003 | SOL-003 | 82 | `TP` |
| `sol003_compound_mul__insecure` | solguard_v2 | Yes | Yes | SOL-003 | SOL-003 | 82 | `TP` |
| `sol003_compound_mul__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol003_compound_sub__insecure` | solguard_v2 | Yes | Yes | SOL-003 | SOL-003 | 82 | `TP` |
| `sol003_compound_sub__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol004_typed_program__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol004_unchecked_program__insecure` | solguard_v2 | Yes | Yes | SOL-004 | SOL-004, SOL-007 | 72 | `TP` |
| `sol005_create_program_address__insecure` | solguard_v2 | Yes | Yes | SOL-005 | SOL-005 | 82 | `TP` |
| `sol005_find_program_address__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol006_discriminator_with_defund__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol006_discriminator_without_defund__insecure` | solguard_v2 | Yes | Yes | SOL-006 | SOL-006 | 90 | `TP` |
| `sol009_canonical_bump_signer__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |
| `sol009_user_bump_signer__insecure` | solguard_v2 | Yes | Yes | SOL-009 | SOL-009 | 82 | `TP` |
| `sol010_mint_shared_signer__insecure` | solguard_v2 | Yes | Yes | SOL-010 | SOL-010 | 82 | `TP` |
| `sol010_unique_destination_signer__secure` | solguard_v2 | No | Yes | — | — | 100 | `TN` |

## Reproduce Locally
```bash
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown
```

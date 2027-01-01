# SolGuard Real-World Corpus Benchmark

**Status:** CURRENT. The 2026-12-25 snapshot in Appendix A is SUPERSEDED. Quote the ledger below, not that snapshot.

This file is the 111-file corpus ledger. Labeled F1 stays in `benchmark/RESULTS.md` §0.A and `benchmark/results.json` `slices`. Wall-clock is not averaged. Each row is one engine, one corpus, and one saved run.

Saved SolGuard `_real_corpus.log` files store rule totals only. They do not store file or line. This report does not assign true-positive or false-positive labels to findings that the logs do not locate.

## Current corpus ledger

README, the pitch deck, and Studio Tab 3 round only the `external-paired` row: Python `1825.49 ms` displays as `1.83s` (4 findings) and Rust `146.96 ms` displays as `147 ms` (6 findings). They do not display the `python-labeled-rerun` clock. `LOC` is `n/a` on the paired logs because those logs do not record lines. `9768` is `benchmark/results.json` `real_corpus.lines_scanned`.

| Run | Source | Log | generated_at | Engine | Files | LOC | Elapsed ms | Findings |
|---|---|---|---|---|---:|---:|---:|---|
| `external-paired` | `benchmark/external/external_comparison.json` | `benchmark/external/logs/solguard-rust-ast/_real_corpus.log` | `2026-12-30 02:16:59 +07` | `solguard-rust-ast` | 111 | n/a | 146.96 | 6 (SOL-003:3, SOL-008:2, SOL-009:1) |
| `external-paired` | `benchmark/external/external_comparison.json` | `benchmark/external/logs/solguard/_real_corpus.log` | `2026-12-30 02:16:59 +07` | `solguard` | 111 | n/a | 1825.49 | 4 (SOL-003:1, SOL-008:2, SOL-009:1) |
| `python-labeled-rerun` | `benchmark/results.json` | `n/a` | `2026-12-30 02:27:36 +07` | `python-stdlib` | 111 | 9768 | 1722.67 | 4 (SOL-003:1, SOL-008:2, SOL-009:1) |

Python findings stay 4 on both saved runs (`SOL-003`: 1, `SOL-008`: 2, `SOL-009`: 1). Rust `syn 2.0` on the paired run is 6 (`SOL-003`: 3, `SOL-008`: 2, `SOL-009`: 1). `SOL-003` is present on every current row. The later Python harness has no separate corpus log. Its record is `benchmark/results.json`.

## Appendix A — SUPERSEDED 2026-12-25 snapshot

**SUPERSEDED.** The text below is the 2026-12-25 CLI pass. It is not the current corpus result. Current counts are the ledger above.

# SolGuard Real-World Corpus Benchmark & False-Positive Audit Report

- **Generated (UTC):** `2026-12-25T13:39:45.522811+00:00`
- **Scanner Invoked (read-only subprocess):** `solguard_cli.py scan --format json`
- **Real Corpus Scanned:** `2` open-source Solana/Anchor repos, **`111` `.rs` files**, **`9768` LOC** in **`3511.99 ms`** total CLI wall-clock time.
- **Real Corpus Findings:** **`3`** total (`2` likely true positive / privileged advisory, `1` likely false positive -> **`33.33%`** measured false-positive rate on production audited repos).
- **Curated Fixture Suite (`fixtures/`):** **`4`** Anchor fixtures (`2` vulnerable, `2` hardened) — Rules covered on vulnerable fixtures: **`10/10`** (`SOL-001..SOL-010`), Hardened false positives: **`0`**, Suite pass: **`True`**.

## 1. Real Open-Source Repository Benchmark

| Repository | Files Scanned | LOC | Wall-Clock Latency (ms) | Total Findings | Likely TP | Likely FP | Est. FP Rate | Score / Grade |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `paxosglobal/solana-programs` | 13 | 624 | 222.18 | 0 | 0 | 0 | 0.00% | 100/100 (A+) |
| `midas-apps/contracts-solana` | 98 | 9144 | 3289.81 | 3 | 2 | 1 | 33.33% | 46/100 (F) |

> **Note on file counts:** `midas-apps/contracts-solana` contains 106 `.rs` files on disk, of which 8 are Cargo build artifacts under `target/debug/build/`; SolGuard's directory walker cleanly skips `target/` and scans all 98 program source `.rs` files.

## 2. Findings Per Rule (`SOL-001..SOL-010`)

| Rule ID | Paxos | Midas | Real Corpus Total | Curated Fixtures Total |
|---|---:|---:|---:|---:|
| `SOL-001` | 0 | 0 | 0 | 1 |
| `SOL-002` | 0 | 0 | 0 | 2 |
| `SOL-003` | 0 | 0 | 0 | 2 |
| `SOL-004` | 0 | 0 | 0 | 3 |
| `SOL-005` | 0 | 0 | 0 | 1 |
| `SOL-006` | 0 | 0 | 0 | 1 |
| `SOL-007` | 0 | 0 | 0 | 3 |
| `SOL-008` | 0 | 2 | 2 | 2 |
| `SOL-009` | 0 | 1 | 1 | 1 |
| `SOL-010` | 0 | 0 | 0 | 2 |

## 3. Curated Adversarial & Hardened Fixture Results (`fixtures/`)

| Fixture | Kind | Latency (ms) | Expected Rules | Detected Rules | Findings | Pass |
|---|---|---:|---|---|---:|:---:|
| `01_vuln_vault_auth_math.rs` | vulnerable | 96.61 | `SOL-001, SOL-002, SOL-003, SOL-004, SOL-006, SOL-007` | `SOL-001, SOL-002, SOL-003, SOL-004, SOL-006, SOL-007` | 11 | PASS |
| `02_vuln_pda_cpi_token2022.rs` | vulnerable | 93.74 | `SOL-004, SOL-005, SOL-008, SOL-009, SOL-010` | `SOL-004, SOL-005, SOL-008, SOL-009, SOL-010` | 7 | PASS |
| `03_hardened_vault_clean.rs` | hardened | 107.32 | `(none)` | `(none)` | 0 | PASS |
| `04_hardened_token2022_rbac.rs` | hardened | 113.08 | `(none)` | `(none)` | 0 | PASS |

## 4. Honest Triage of Real-Repository Findings (TP vs FP)

Every finding emitted on `paxosglobal/solana-programs` (0 findings) and `midas-apps/contracts-solana` (3 findings) was verified directly against the surrounding Rust source code on disk.

### `paxosglobal/solana-programs` (0 findings: 0 Likely TP, 0 Likely FP)

_No findings emitted._

### `midas-apps/contracts-solana` (3 findings: 2 Likely TP, 1 Likely FP)

| # | Rule | Severity | Location | Verdict | Category | Verified Source Evidence |
|---:|---|---|---|---|---|---|
| 1 | `SOL-009` | HIGH | `programs/midas-vault/src/utils.rs:429` | Likely FP | `helper_untyped_cpi_program_validated_by_caller` | Helper `mint_token` derives canonical `vault_pda_bump_seed` via `Pubkey::find_program_address` and accepts `token_authority_program: &AccountInfo<'info>` (untyped locally, causing SOL-009), while its instruction callers (`approve_mint_request.rs:95`, `mint_instant.rs:183`) validate `token_authority_program: Program<'info, TokenAuthority>`. |
| 2 | `SOL-008` | HIGH | `programs/token-authority/src/instructions/set_authority.rs:87` | Likely TP (Advisory) | `privileged_unconstrained_t2022_authority` | Admin-gated `set_authority` maps raw `u8` to `AuthorityType::PermanentDelegate` / `AuthorityType::TransferHookProgramId` and passes arbitrary `new_authority: Option<Pubkey>` without an on-chain allowlist/validation (`require!`), representing a real privileged centralization risk (also panics on unknown `u8`). |
| 3 | `SOL-008` | HIGH | `programs/token-authority/src/instructions/set_authority.rs:89` | Likely TP (Advisory) | `privileged_unconstrained_t2022_authority` | Admin-gated `set_authority` maps raw `u8` to `AuthorityType::PermanentDelegate` / `AuthorityType::TransferHookProgramId` and passes arbitrary `new_authority: Option<Pubkey>` without an on-chain allowlist/validation (`require!`), representing a real privileged centralization risk (also panics on unknown `u8`). |

## 5. Actionable False-Positive Reduction Recommendations for `solguard-stvn`

After `solguard-stvn` F05 precision hardening, SolGuard achieves **10/10 rule recall** on vulnerable Anchor patterns, **0 false positives** on hardened fixtures, and cuts real-corpus alerts across 111 real files (9768 LOC, **3511.99 ms**) down to **3 total findings** (2 likely TP, 1 likely FP — eliminating **45 / 46** baseline false positives from the pre-F05 48-finding run):

| Priority | Rule | Observed FP Impact | Root Cause in `auditor.py` | Concrete Engineering Fix |
|---|---|---|---|---|
| **P2** | `SOL-009` | 1 / 3 remaining real findings | Cross-module helper functions (e.g. `midas-vault/src/utils.rs:429` `mint_token`) accept `&AccountInfo<'info>` for CPI program targets even when all instruction callers validate `Program<'info, TokenAuthority>` in `#[derive(Accounts)]`. | Add lightweight inter-procedural call-site tracing (mapping helper parameters to caller `Context<T>` typed `Program<'info, ...>` fields) or emit a LOW/INFO defensive advisory recommending typed `&Program<'info, T>` helper signatures. |
| **DONE (F05)** | `SOL-001/002/004/006/007/008/009` | 45 / 46 baseline FPs eliminated (97.83% FP reduction vs pre-F05 48-finding run) | Pre-F05 parser gaps: multi-line `#[account(...)]` hiding `/// CHECK:` (`SOL-007`), `address = ...` & RBAC PDA bindings (`SOL-002`), PDA lookup keys (`SOL-001`), typed SPL multisig `invoke_signed` (`SOL-004`), modern `assign`+`realloc(0)` closure (`SOL-006`), helper `&Interface<TokenInterface>` (`SOL-008`), and snake_case canonical bumps (`SOL-009`). | Verified resolved in `solguard-stvn` F05 while preserving 10/10 vulnerable fixture recall and both genuine Token-2022 `PermanentDelegate`/`TransferHookProgramId` advisories. |

## 6. Key Takeaway

- **Speed & Zero-Dependency Strength:** Full subprocess scan of 111 real `.rs` files (9768 LOC across Paxos + Midas) completes in **3511.99 ms** (3.51s) with pure Python 3 stdlib.
- **Honest Signal-to-Noise Assessment:** On canonical vulnerable/hardened fixtures, detection accuracy is **10/10 rules with 0 FPs**. On mature audited multi-program repositories (Paxos, Midas), F05 precision hardening slashed total alerts from **48 -> 3** (`paxosglobal/solana-programs`: `7 -> 0`, `midas-apps/contracts-solana`: `41 -> 3`) and cut false positives from **46 -> 1** (**97.83% FP reduction**; `33.33%` FP rate on the 3 remaining alerts), preserving both genuine privileged centralization advisories (`SOL-008` in `token-authority/src/instructions/set_authority.rs:87,89` for Token-2022 `PermanentDelegate` / `TransferHookProgramId`) with only 1 remaining inter-procedural helper FP (`SOL-009` in `midas-vault/src/utils.rs:429`).

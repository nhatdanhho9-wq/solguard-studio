# SolGuard Studio v2.0.1

## 30-second judge path · Demo Day & Race Update #4

SolGuard helps Solana Anchor teams review code before release. Its Rust `syn 2.0` and Python engines cover 13 rules. The [92-case benchmark](benchmark/RESULTS.md) reports **100% F1** on 81 idiomatic cases and **96.3% F1** on 35 Sealevel cases (Auditware Radar scored 92.9%). The [eight-protocol timing study](demo_submission/REAL_WORLD_AUDIT_REPORT.md) measured a **37.9×** Rust speedup.

**[Read the seven slides](demo_submission/PITCH.md)** · [Live Studio](https://solguard.dtmino.com) · [Public /pitch after rollout](https://solguard.dtmino.com/pitch) · [VS Code .vsix](vscode-extension/solguard-vscode-2.0.0.vsix?raw=true) · [Benchmark results](benchmark/RESULTS.md)

**Three-minute walkthrough.** Read the slides, compare the default vault with **Hardened Vault** in Studio, then open **Benchmarks** and switch between the 81, 35 and 92 case views. The first two groups overlap. Use the slides in this repository while the live site runs the older build.

Studio is **v2.0.1** (`STUDIO_VERSION` in `server.py`). The CLI reports **v2.0.0** (`TOOL_VERSION` in `solguard_cli.py`). The extension package is **v2.0.0** (`solguard-vscode-2.0.0.vsix`). Both `server.py` and `inspector_server.py` serve the [interactive deck](demo_submission/DEMO_DAY_DECK.html) at `GET /pitch`. The Inspector header links to Live Studio and the Pitch Deck. Studio serves the [hosted extension](https://solguard.dtmino.com/downloads/solguard-vscode-2.0.0.vsix). Use the repository download above with Python 3.11+. For the full Rust setup shown in Studio and slide 5, [configure `solguard.cliDir`](#10x-developer-experience-daily-workflow-adoption). After the commands below, open `http://127.0.0.1:8080/pitch`.

### Reproduce the 92 cases locally

The benchmark command needs Python 3.11+. `bash verify.sh` also needs Git, Node.js, Rust with Cargo, and a Python that can import Playwright. Create it with `python3 -m venv .venv && .venv/bin/python -m pip install playwright`. UI tests launch Playwright's Chromium, then system `google-chrome` or Chromium. `benchmark_sandbox/real_corpus is optional` and is skipped when that private directory is absent.

```bash
git clone https://github.com/nhatdanhho9-wq/solguard-studio.git
cd solguard-studio
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format json -o /tmp/solguard_bench.json
# verify.sh builds solguard-ast with Cargo and finds Playwright in .venv or PATH.
# benchmark_sandbox/real_corpus is optional and is skipped when that private directory is absent.
bash verify.sh
# Foreground process. In a browser open http://127.0.0.1:8080/pitch
# and http://127.0.0.1:8080/downloads/solguard-vscode-2.0.0.vsix
python3 server.py --host 127.0.0.1 --port 8080
```

---

## Install-Free Quickstart

Requires **Python 3.11+** for zero-dependency mode (no `pip install`), or the optional compiled Rust `syn 2.0` binary (`solguard-ast`, `3.3 MB`, 13 rules `SOL-001..SOL-013`) for `37.9x` faster scanning across large workspaces.

```bash
git clone https://github.com/nhatdanhho9-wq/solguard-studio.git
cd solguard-studio

# Use the bundled examples, or set the path to your own programs/ directory.
source_dir=benchmark/cases/solguard_extended

# List built-in Solana/Anchor security rules
python3 solguard_cli.py rules

# Scan a single Anchor file or full programs/ directory with unified Rust patch previews
python3 solguard_cli.py scan "$source_dir" --fix-preview

cargo build --release --manifest-path rust_engine/Cargo.toml --locked
# Run with the compiled Rust syn 2.0 AST engine (13 rules: SOL-001..SOL-013)
python3 solguard_cli.py scan "$source_dir" --engine rust-syn --fix-preview

# Fail CI if any HIGH or CRITICAL finding is detected + emit OASIS SARIF 2.1.0
python3 solguard_cli.py scan "$source_dir" --format sarif --fail-on high --output solguard-results.sarif

# Optional only. Requires a separate local SolGuard GPU service running
# Qwen/Qwen2.5-Coder-3B-Instruct on CUDA. Set SOLGUARD_GPU_TRIAGE_URL
# if it uses another port. Skip this step unless /health returns ready=true.
curl -fsS "${SOLGUARD_GPU_TRIAGE_URL:-http://127.0.0.1:8100}/health"
python3 solguard_cli.py scan "$source_dir" --fix-preview --ai-triage
```

---

## 10x Developer Experience (Daily Workflow Adoption)

- **Packaged VS Code Extension (`vscode-extension/solguard-vscode-2.0.0.vsix`, package version 2.0.0):**
  Install Python 3.11+. The VSIX bundles `auditor.py`, `patch_suggester.py`, `rust_engine_bridge.py`, and `rust_ast.py` for the Python engine. Set `solguard.cliDir` to a full checkout that contains `solguard_cli.py` when you want the compiled `solguard-ast` binary. Set `solguard.pythonPath` if `python3` is not Python 3.11+.

  With `solguard.auditOnSave` at its default (`true`), the extension scans a Rust file on open and on save. The status bar starts at **Ready**. Opening a Rust file, saving it, or running **SolGuard: Audit Active Anchor File** starts a scan. The [screenshot](evidence/vscode-installed-1440x900.png) shows the **Problems** panel after a save. `node vscode-extension/test/extension.test.js` checks Attack-Path hover text, Quick Fix edits for `SOL-001`, `SOL-011`, and `SOL-013`, and an in-memory dirty buffer when `auditDocument` runs.
  ```bash
  code --install-extension vscode-extension/solguard-vscode-2.0.0.vsix
  ```
- **One-Command Pre-Commit Hook:**
  ```bash
  bash scripts/install-pre-commit.sh
  ```
- **GitHub PR Inline Suggestion Bot & Reusable SARIF Action:**
  - [`.github/workflows/solguard-audit.yml`](.github/workflows/solguard-audit.yml) — SARIF 2.1.0 upload to GitHub Code Scanning.
  - [`.github/workflows/solguard-pr-review.yml`](.github/workflows/solguard-pr-review.yml) + `pr_comment_bot.py` — diff-scoped PR inline review comments with 1-click GitHub ```` ```suggestion ```` blocks.
- **Opt-In Local RTX 3060 GPU AI Triage (`gpu_triage.py`):**
  Runs `Qwen/Qwen2.5-Coder-3B-Instruct` locally at **`$0.00` API cost** for plain-English exploit & fix triage, cleanly separated so the deterministic static engine is never mutated by an LLM and works 100% offline.

---

## Built-In Security Rules (`SOL-001` – `SOL-013`)

| Rule ID | Engine | Severity | Vulnerability Class | What SolGuard Checks |
| --- | --- | --- | --- | --- |
| `SOL-001` | Python + Rust `syn` | CRITICAL | Missing Signer Verification | `authority`/`admin`/`owner`/`signer`/`payer` as `AccountInfo`/`UncheckedAccount` without `Signer<'info>` or `#[account(signer)]`. |
| `SOL-002` | Python + Rust `syn` | CRITICAL | Missing Ownership / `has_one` Constraint | Mutable `Account<'info, T>` lacking `has_one`, `seeds`, `constraint`, `close`, or `init`. |
| `SOL-003` | Python + Rust `syn` | HIGH | Unchecked Financial Arithmetic | Raw `+`/`-`/`*` assignments and compound `+=`/`-=`/`*=`/`/=` on financial variables without `checked_*`/`saturating_*`. |
| `SOL-004` | Python + Rust `syn` | HIGH | Arbitrary CPI / Program Spoofing | Untyped program `AccountInfo`/`UncheckedAccount` without `address = ...`, or raw `invoke()`/`invoke_signed()` without typed `CpiContext::new`. |
| `SOL-005` | Python + Rust `syn` | HIGH | Non-Canonical PDA Derivation | `Pubkey::create_program_address` called without `find_program_address`. |
| `SOL-006` | Python + Rust `syn` | MEDIUM | Unsafe Manual Account Closure | Manual `lamports.borrow_mut() = 0` without `CLOSED_ACCOUNT_DISCRIMINATOR` + `force_defund` guard or Anchor `close = ...`. |
| `SOL-007` | Python + Rust `syn` | MEDIUM | Missing `/// CHECK:` Safety Invariant | `UncheckedAccount` or `AccountInfo` missing a `/// CHECK:` doc comment above the field. |
| `SOL-008` | Python + Rust `syn` | HIGH | Token-2022 Unsafe Extension / CPI | Unvalidated `TransferHook`/`PermanentDelegate` authority (ignoring `#[error_code]` enum variants), or `mint_to`/`transfer_checked` CPI without `Token2022`/`TokenInterface`. |
| `SOL-009` | Python + Rust `syn` | HIGH | Unsafe CPI Signer Propagation | `CpiContext::new_with_signer` / `invoke_signed` targeting an untyped program account or using caller-supplied seed/bump parameters. |
| `SOL-010` | Python + Rust `syn` | HIGH | PDA Missing `bump` or Seed Collision | `#[account(seeds = [...])]` missing `bump`, mint-only `with_signer` PDA sharing, or duplicate unscoped seeds. |
| `SOL-011` | Python + Rust `syn` | HIGH | Duplicate Mutable Accounts | Multiple mutable `Account<'info, T>` of identical type lacking inequality constraint (`a.key() != b.key()`). |
| `SOL-012` | Python + Rust `syn` | CRITICAL | Account Reinitialization | Unchecked `AccountInfo` initialization without Anchor `init` or `is_initialized` guard. |
| `SOL-013` | Python + Rust `syn` | HIGH | Sysvar Address Spoofing | Raw sysvar `AccountInfo` loaded via `from_account_info` without `Sysvar<'info, T>` or canonical `address = sysvar::*::ID`. |

---

## Live Web Studio (`server.py`, persistent on `0.0.0.0:8080`)

```bash
python3 server.py --host 0.0.0.0 --port 8080
```

- **Tab 1 — Static Auditor & Attack-Path Studio (`/`):** Toggle Python stdlib (13 rules) vs compiled Rust `syn 2.0` AST (13 rules), inspect the interactive **Account-Constraint Visualizer**, 3-step **Attack-Path** traces, side-by-side + unified **Rust Fix Diffs**, Markdown export, and opt-in RTX 3060 GPU triage.
- **Tab 2 — Live GitHub Repo URL Auditor:** Paste any public Solana/Anchor GitHub URL (with curated Paxos, Midas, Squads v4, Jito presets) to shallow-clone and audit real code in seconds.
- **Tab 3 — Interactive 8-Tool Benchmark Explorer:** Filterable 92-case TP/FP/FN comparison across 8 real executed tools + 8 real-world public Solana protocol audits.
- **Tab 4 & `/inspector` — Live Solana Mainnet Beta RPC & Token-2022 Authority Inspector:** Queries real Mainnet JSON-RPC (`finalized` commitment) for SPL/Token-2022 mint extensions (verified live on PYUSD with 8 extensions) and BPF Loader v3 `ProgramData` upgrade authorities (verified live on Jupiter v6) with shareable filters, Markdown PR attachments, and JSON exports.
- **Tab 5 — DX, `.vsix` Download & Live Tests:** download `solguard-vscode-2.0.0.vsix` at `/downloads/solguard-vscode-2.0.0.vsix`. The same extension scans on open and on save. The panel also shows live RTX 3060 VRAM telemetry and a live `unittest` runner.

---

## Measured Head-to-Head Benchmark (92 Labeled Cases + 111-File Corpus)

All 8 analyzers below were installed/compiled and executed live on the exact same **92 labeled Anchor programs** (`coral-xyz/sealevel-attacks` + `solguard_extended` + `solguard_v2`), with every raw per-case log saved under [`benchmark/external/logs/`](benchmark/external/logs/). Full report: [`benchmark/external/EXTERNAL_COMPARISON.md`](benchmark/external/EXTERNAL_COMPARISON.md) and [`benchmark/RESULTS.md`](benchmark/RESULTS.md).

| Tool | Runnable | All-Idiomatic P / R / F1 (81) | In-Scope F1 (81) | 111-File Corpus Noise | Notes / Honest Trade-offs |
| --- | ---: | ---: | ---: | ---: | --- |
| **SolGuard v2.0 (Rust `syn 2.0`, 13r)** | 92/92 | **100.0% / 100.0% / 100.0%** | **100.0%** | **6** (`147 ms`) | Single static binary; leads Radar on 35 Sealevel at `96.3%` F1 (TP=13 FP=1 FN=0 TN=21); all 92 cases `98.8%` F1 |
| **SolGuard v2.0 (Python Stdlib, 13r)** | 92/92 | **100.0% / 100.0% / 100.0%** | **100.0%** | **4** (`1.83s`) | Zero deps; same `96.3%` Sealevel F1 as the Rust engine (up from v1.0 `85.7%` F1 on 44 cases) |
| **Auditware Radar (`3439053`)** | 92/92 | 75.6% / 73.8% / **74.7%** | 74.7% | **70** (`5.82s`) | `92.9%` F1 on 35 Sealevel (TP=13 FP=2); SolGuard leads that slice at `96.3%`; 45 broader DeFi templates |
| **Solana Fender (`v0.5.4`)** | 92/92 | 61.2% / 71.4% / **65.9%** | 65.9% | 142 (`144 ms`) | Fast native Rust CLI; high FP noise on clean Anchor code |
| **Sec3 X-Ray (`v0.0.6`)** | 92/92 | 100.0% / 47.6% / **64.5%** | 64.5% | Blocked | `100%` precision on idiomatic Anchor; requires `Cargo.toml` |
| **Solsec (`v0.2.1`)** | 92/92 | 62.1% / 42.9% / **50.7%** | 50.7% | 87 (`47 ms`) | Lightweight Rust regex CLI; high FP noise |
| **Anchor Sentinel (`v0.5.0`)** | 92/92* | 50.0% / 45.2% / **47.5%** | 47.5% | 0 (`115 ms`)* | Still exits on a raw `.rs` folder. *92/92 uses a source-projected IDL 0.30 (name/signer/mut only). Corpus 0 is a `lib.rs`-only loader blind spot, not a clean audit. |
| **Rust `cargo clippy` (`0.1.101`)** | 0/92 | Blocked | Blocked | Blocked | Requires full `Cargo.toml` + `anchor-lang` crate graph; 0 Anchor rules |

- **Real-World Validation (`8` Public Tier-1 Protocols, `459` `.rs` files, `103,888` LOC):**
  `solguard-ast` (Rust `syn 2.0`, 13 rules) audits all 8 repos (`Paxos`, `Midas`, `Squads v4`, `Jito`, `Marinade`, `Raydium CLMM`, `Orca Whirlpools`, `Drift faucet`) in **`1.17s`** (`261` findings) vs **`44.57s`** in Python 13-rule (`308` findings — **`37.9x` faster**). Release `[profile.release] overflow-checks = true` suppressed `102` Rust / `78` Python `SOL-003` hits (Marinade, Raydium, Midas). Orca keeps `SOL-003` because that workspace sets `overflow-checks = false`. Drift's full **`187`-file / `152,968`-LOC** monorepo still audits in **`1.36s`** (`118` findings, including `19` `SOL-003`). See [`demo_submission/REAL_WORLD_AUDIT_REPORT.md`](demo_submission/REAL_WORLD_AUDIT_REPORT.md).

---

## Running Full Verification

```bash
bash verify.sh
```

On a fresh clone, Cargo builds `rust_engine` when Cargo is installed. The script then runs `py_compile`, the Python unit/CLI/RPC/server-E2E/DX/GPU/Rust-AST suites, the external-benchmark tests, Playwright desktop and mobile UI tests (bundled Chromium, then system `google-chrome`), and the 92-case labeled benchmark gate. `benchmark_sandbox/real_corpus` is optional: when that private directory is present the gate still requires `<= 8` findings, and when it is absent the script prints `REAL_CORPUS_BENCHMARK_GATE SKIP` and continues. The gate calls `git`, `node vscode-extension/test/extension.test.js`, and Cargo. Install Git, Node.js, Rust with Cargo, Python 3.11+, Playwright (`python3 -m venv .venv && .venv/bin/python -m pip install playwright`), and Google Chrome or Chromium before running it.

## Public host check

`outbox/r003_public_pitch.json` records the 2027-01-01 09:18 UTC probe of `https://solguard.dtmino.com`. `/` and `/inspector` returned HTTP 200 from an older tree. `/downloads/solguard-vscode-2.0.0.vsix` returned HTTP 200 and matched this repository file. `/pitch` returned HTTP 404. After the Quick Fix correction, the 11:26 UTC check still found the older deck route and an older hosted VSIX with the same version. Use `demo_submission/PITCH.md` or local `GET /pitch` for this deck. Zone 2 publishes the public deck route. `inspector_server.py` does not serve the `.vsix` archive. It rewrites deck download links to `https://solguard.dtmino.com/downloads/`.

## Honest Scope & License

Static analysis catches high-frequency Anchor vulnerabilities early in IDE and PR workflows; it complements (and does not replace) fuzzing, economic review, and manual security audits before mainnet launch. Released under the [MIT License](LICENSE).

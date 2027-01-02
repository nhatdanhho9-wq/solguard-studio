# SolGuard Studio v2.0.1

## 30-second judge path · Demo Day & Race Update #4

**[Live Studio](https://solguard.dtmino.com)** · **[Pitch Deck](https://solguard.dtmino.com/pitch)** · **[Download VS Code .vsix](vscode-extension/solguard-vscode-2.0.0.vsix?raw=true)** · [Run 92 cases](#reproduce-the-92-cases-locally) · [Screenshots](evidence/README.md)

SolGuard helps Solana Anchor teams catch security mistakes before merging a pull request. Its deterministic Rust `syn 2.0` and Python engines run 13 rules. Both scored **98.8% F1** on [92 labeled cases](benchmark/RESULTS.md) with one false positive. Rust ran **37.9×** faster in a separate [eight-protocol study](demo_submission/REAL_WORLD_AUDIT_REPORT.md).

**Three minutes in the browser**

Use the built-in samples. Live Studio sends code to the server for static scans. Clicking [Explain](#optional-gpu-triage) sends the full source file and selected finding to that server for GPU analysis. For private code, use the [offline CLI](#install-free-quickstart).

1. In **Live Studio**, switch from **Vulnerable Vault** (12 findings) to **Hardened Vault** (0). Switch back to inspect a suggested fix.
2. In **Head-to-Head Benchmarks**, select **Sealevel Attacks Suite** (35 cases, **96.3% F1** vs. Auditware Radar at 92.9%), then **In-Scope Idiomatic** (81 cases, **100% F1**). These groups overlap. **All 92 Cases** shows the combined result.
3. Jump to a judging criterion in the **Pitch Deck** — [Problem & Solution](https://solguard.dtmino.com/pitch?slide=2) · [Market Size & Go-to-Market](https://solguard.dtmino.com/pitch?slide=6) · [Founder Fit](https://solguard.dtmino.com/pitch?slide=7).

For this build, use the checkout VSIX linked above. [Check the release hashes](#public-host) before using the [hosted VSIX](https://solguard.dtmino.com/downloads/solguard-vscode-2.0.0.vsix). [View static slides](demo_submission/PITCH.md).

### Reproduce the 92 cases locally

With Git and Python 3.11+, run the Python standard library benchmark from a fresh clone.

```bash
git clone https://github.com/nhatdanhho9-wq/solguard-studio.git
cd solguard-studio
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown
```

Look for **42 true positives, 1 false positive, 0 missed cases and 49 true negatives** in the row that includes manual variants. For JSON, replace `--format markdown` with `--format json -o solguard_bench.json` and read `slices.in_scope_all.f1` (`0.9882`).

<details>
<summary>Optional full verification and local server</summary>

For the full check, install Node.js and Rust with Cargo. Playwright uses bundled Chromium or a system browser such as `google-chrome`. If neither is installed, run `.venv/bin/playwright install chromium` before `bash verify.sh`. On a cold Cargo cache, the first run downloads locked Rust dependencies for the scanner and the [Anchor Quick Fix test](evidence/vscode-quick-fix.json). The optional private corpus is skipped when absent. All 92 labeled cases still run. The desktop render test needs VS Code and a display. Live GPU tests require a running service. The test log lists any skips.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install playwright
bash verify.sh
```

To view the deck locally, run the server and open [localhost /pitch](http://127.0.0.1:8080/pitch).

```bash
python3 server.py --host 127.0.0.1 --port 8080
```

Both `server.py` and `inspector_server.py` serve the [interactive deck](demo_submission/DEMO_DAY_DECK.html) at `GET /pitch` and serve the verified extension archive directly at `/downloads/solguard-vscode-2.0.0.vsix` (returning HTTP 503 and `release_ready: false` if the archive is stale or corrupted). The Inspector header links to Live Studio and the Pitch Deck.

Studio is **v2.0.1** (`STUDIO_VERSION` in `server.py`). The Authority Inspector displays **SolGuard Studio v2.0.1**. The CLI reports **v2.0.0** (`TOOL_VERSION` in `solguard_cli.py`). The Rust engine is **v2.0.0** (`rust_engine/Cargo.toml`). The extension package is **v2.0.0** (`solguard-vscode-2.0.0.vsix`).

</details>

## Install-Free Quickstart

From the cloned repository, scan one bundled Anchor program with Python 3.11+. The default CLI uses only the standard library.

```bash
python3 solguard_cli.py scan benchmark/cases/solguard_extended/sol003_unchecked_arithmetic__insecure --fix-preview
```

Expect one **SOL-003** finding at `src/lib.rs:6`. The preview replaces unchecked subtraction with `checked_sub` and leaves the file unchanged. To scan all the examples from slide 7, run `python3 solguard_cli.py scan benchmark/cases/solguard_extended --fix-preview`. Replace the sample path with your own `programs/` directory to scan a workspace.

### Optional Rust engine

Build once with Cargo from the repository root. Use `--engine rust-syn` to scan with the compiled Rust `syn 2.0` engine.

```bash
cargo build --release --manifest-path rust_engine/Cargo.toml --locked
python3 solguard_cli.py scan benchmark/cases/solguard_extended --engine rust-syn --fix-preview
```

## Developer workflow

### VS Code

Install Python 3.11+ and [download the extension from this checkout](vscode-extension/solguard-vscode-2.0.0.vsix?raw=true). In VS Code, choose **Extensions → … → Install from VSIX** and select the downloaded file. From a browser download you can run `code --install-extension ~/Downloads/solguard-vscode-2.0.0.vsix`, or from a checkout run the following command.

```bash
code --install-extension vscode-extension/solguard-vscode-2.0.0.vsix
```

Open a Rust file and check **Problems**. With `solguard.auditOnSave` enabled by default, SolGuard scans a Rust file on open and on save, including a file already open at startup. **Ready** means the extension is loaded. Use **SolGuard: Audit Active Anchor File** to scan manually. When a source cannot be read, Rust parsing fails, analysis scope is unconfirmed, or release `overflow-checks = true` suppresses `SOL-003` hits, both single-file and workspace scans flag **Review** instead of clean. Workspace scans cover all open folders and preserve newer file diagnostics. Reopen the lightbulb menu after a rescan to use the latest GPU triage action. Unsaved edits invalidate stale Quick Fixes until you re-audit ([unsaved-edit Quick Fix menu](evidence/vscode-quick-fix-unsaved-1440x900.png)) so old line offsets cannot overwrite newer edits.

Leave `solguard.engine` at `auto` and `solguard.cliDir` empty. The bundled Python scanner needs no checkout or Cargo build. Set `solguard.pythonPath` if `python3` does not point to Python 3.11+.

For Rust, the extension looks for `solguard-ast` in the workspace, on `PATH`, in `~/.cargo/bin` and in `~/.local/bin`. Use `solguard.rustBin` for a custom binary path. Run **SolGuard: Select Static Analyzer Engine** to see the detected binary or switch engines. Hover over the SolGuard status after a scan to confirm which engine ran.

<details>
<summary>Extension contents and Quick Fix checks</summary>

The VSIX bundles `auditor.py`, `patch_suggester.py`, `rust_engine_bridge.py` and `rust_ast.py`. The [Problems panel](evidence/vscode-installed-1440x900.png) shows SOL-003 arithmetic hints and `has_one = authority` for SOL-002. The SOL-003 Quick Fix uses `anchor_lang::prelude::ProgramError::ArithmeticOverflow`. Run `node vscode-extension/test/extension.test.js` to check Attack-Path hovers, version-checked Quick Fix edits for SOL-001, SOL-003, SOL-011 and SOL-013, GPU destination/scope disclosure, and how `auditDocument` reads unsaved changes.

</details>

### CI and pre-commit

**Preview the latest commit.** In Tab 5, expand **GitHub PR bot · Preview locally** and click **Copy command**. Run it from the root of the clean checkout above. It prints a JSON review without a token or a GitHub post. Exit 1 means the review would block the change. Exit 2 means the comparison failed.

```bash
python3 pr_comment_bot.py --base-ref HEAD~1 --dry-run
```

`HEAD~1` is the parent of the latest commit. For a depth-one clone, run `git fetch --deepen=1 origin` once with access to the remote. A repository with only its initial commit needs a second commit for comparison. The 92-case benchmark works without history.

To export SARIF, run the following command. The bundled examples intentionally trigger exit code 1 because they include high-severity findings.

```bash
python3 solguard_cli.py scan benchmark/cases/solguard_extended --format sarif --fail-on high --output solguard-results.sarif
```

- Run `bash scripts/install-pre-commit.sh` to check staged files before commits in this checkout. Both CLI scans (whenever `--fail-on` is not `none`) and the pre-commit hook require **REVIEW** (exit 1) when workspace `[profile.release] overflow-checks = true` suppresses `SOL-003` hits, because overflow checks still panic at runtime instead of returning cleanly. Use `--fail-on none` (or `SOLGUARD_FAIL_ON=none`) to report without blocking.
- The [SARIF workflow](.github/workflows/solguard-audit.yml) and [PR workflow](.github/workflows/solguard-pr-review.yml) share `--ci-scope`, scanning all Git-tracked `.rs` files outside `benchmark/cases/` and local scratch/corpus directories while keeping the 92-case benchmark in a separate job.
- The PR workflow compares Rust sources and Cargo release profiles with the merge base. With `--report-json`, the bot checks file scope and rescans the pinned HEAD with the report's engine. Local edits cannot replace the committed code in suggestions. Without `--base-ref`, ambiguous local changes require **REVIEW**.
- Removing a signer constraint can trigger `REQUEST_CHANGES` even when the diff has no added lines. The review summary lists new issues outside the diff. Inline suggestions require the entire edit to fit on changed lines.

### Optional GPU triage

In the Static Auditor, clicking **Explain with server GPU** sends the selected finding and the full source file from that audit to the Studio server at `/api/gpu-triage`. The server forwards finding details and nearby lines to the GPU service. In VS Code, GPU triage discloses the exact configured destination URL and data scope (`±12` nearby lines for direct `/triage` vs. full audited file for `/api/gpu-triage`) in a confirmation dialog before sending anything. Triage runs only on request and leaves static findings unchanged.

Try **Vulnerable Vault** when the RTX 3060 is ready. See the [VS Code pre-send confirmation dialog](evidence/vscode-gpu-confirm-1440x900.png) and [VS Code WebviewPanel result](evidence/vscode-gpu-1440x900.png), which show the destination/scope disclosure and separate the SOL-003 explanation from the suggested Rust edit.

For CLI use, run a separate local GPU service with `Qwen/Qwen2.5-Coder-3B-Instruct` on CUDA. Check that `/health` reports `ready: true` before running the second command.

```bash
curl -fsS "${SOLGUARD_GPU_TRIAGE_URL:-http://127.0.0.1:8100}/health"
python3 solguard_cli.py scan benchmark/cases/solguard_extended --fix-preview --ai-triage
```

---

## Built-In Security Rules (`SOL-001` – `SOL-013`)

| Rule ID | Engine | Severity | Vulnerability Class | What SolGuard Checks |
| --- | --- | --- | --- | --- |
| `SOL-001` | Python + Rust `syn` | CRITICAL | Missing Signer Verification | `authority`/`admin`/`owner`/`signer`/`payer` as `AccountInfo`/`UncheckedAccount` without `Signer<'info>` or `#[account(signer)]`. |
| `SOL-002` | Python + Rust `syn` | CRITICAL | Missing Ownership / `has_one` Constraint | Mutable `Account<'info, T>` (including `init_if_needed`) lacking a signer-bound `has_one`, `address`, `seeds`, `constraint`, `close`, or bare `init`. |
| `SOL-003` | Python + Rust `syn` | HIGH | Unchecked Financial Arithmetic | Raw `+`/`-`/`*` assignments and compound `+=`/`-=`/`*=`/`/=` on financial variables without `checked_*`/`saturating_*`. |
| `SOL-004` | Python + Rust `syn` | HIGH | Arbitrary CPI / Program Spoofing | Untyped program `AccountInfo`/`UncheckedAccount` without `address = ...`, or raw `invoke()`/`invoke_signed()` without typed `CpiContext::new`. |
| `SOL-005` | Python + Rust `syn` | HIGH | Non-Canonical PDA Derivation | `Pubkey::create_program_address` called without `find_program_address`. |
| `SOL-006` | Python + Rust `syn` | MEDIUM | Unsafe Manual Account Closure | Manual `lamports.borrow_mut() = 0` without `CLOSED_ACCOUNT_DISCRIMINATOR` + `force_defund` guard or Anchor `close = ...`. |
| `SOL-007` | Python + Rust `syn` | MEDIUM | Missing `/// CHECK:` Safety Invariant | `UncheckedAccount` or `AccountInfo` missing a `/// CHECK:` doc comment above the field. |
| `SOL-008` | Python + Rust `syn` | HIGH | Token-2022 Unsafe Extension / CPI | Unvalidated `TransferHook`/`PermanentDelegate` authority (ignoring `#[error_code]` enum variants), or `mint_to`/`transfer_checked` CPI without `Token2022`/`TokenInterface`. |
| `SOL-009` | Python + Rust `syn` | HIGH | Unsafe CPI Signer Propagation | `CpiContext::new_with_signer` / `invoke_signed` targeting an untyped program account or using caller-supplied seed/bump parameters. |
| `SOL-010` | Python + Rust `syn` | HIGH | PDA Missing `bump` or Seed Collision | `#[account(seeds = [...])]` missing `bump`, mint-only `with_signer` PDA sharing, or duplicate unscoped seeds. |
| `SOL-011` | Python + Rust `syn` | HIGH | Duplicate Mutable Accounts | Multiple mutable `Account<'info, T>` of identical type lacking inequality constraint (`a.key() != b.key()`). |
| `SOL-012` | Python + Rust `syn` | CRITICAL | Account Reinitialization | Manual `AccountInfo` Borsh rewrites or custom-state `#[account(init_if_needed)]` without a polarity-verified `is_initialized`/discriminator guard rejecting already-initialized accounts before writing. |
| `SOL-013` | Python + Rust `syn` | HIGH | Sysvar Address Spoofing | Raw sysvar `AccountInfo` loaded via `from_account_info` without `Sysvar<'info, T>` or canonical `address = sysvar::*::ID`. |

---

## Live Web Studio (`server.py`, persistent on `0.0.0.0:8080`)

```bash
python3 server.py --host 0.0.0.0 --port 8080
```

- **Tab 1 — Static Auditor & Attack-Path Studio (`/`):** Toggle Python stdlib (13 rules) vs compiled Rust `syn 2.0` AST (13 rules), inspect the interactive **Account-Constraint Visualizer**, 3-step **Attack-Path** traces, side-by-side + unified **Rust Fix Diffs**, Markdown export, and opt-in RTX 3060 GPU triage. Unconfirmed non-Rust or parse-error inputs report **Review** instead of `100/100`.
- **Tab 2 — Live GitHub Repo URL Auditor:** Paste any public Solana/Anchor GitHub URL (with curated Paxos, Midas, Squads v4, Jito presets) to shallow-clone and audit real code in seconds. Changing repository, branch, subdirectory, or engine marks previous results stale, disables stale Export, and keeps the engine badge aligned with the displayed report; clone errors guide users to verify public URLs or branch names without leaking raw Git stderr.
- **Tab 3 — Head-to-Head Benchmarks.** Compare the two engines and five external tools on 92 cases. Clippy is marked blocked. The 111-file noise study and the timing study on eight public protocols use separate datasets.
- **Tab 4 — Live Mainnet RPC Inspector.** Choose **PYUSD** for mint extensions or **Jupiter v6** for `ProgramData`. Filter the checks, then use **Copy for PR** or **Save Markdown**. **Copy live link** preserves the address and filter. **Export full JSON** includes every check.
- **[Mainnet Authority Map](https://solguard.dtmino.com/inspector).** Open the standalone Authority Inspector to explore relationships by address and role. **Copy for PR** and **Save Markdown** include the visible fields. **Copy live link** runs a new lookup with the same filter. **Save JSON** keeps the full snapshot.
- **Tab 5 — DX, VS Code and tests.** Try `python3 solguard_cli.py rules` from the repository root, download the VSIX or run tests. The panel also shows GPU status.

---

## Measured Head-to-Head Benchmark (92 Labeled Cases + 111-File Corpus)

The 92 cases include 35 public Sealevel programs and 57 author-written regression cases. The idiomatic subset excludes 11 manual checks. The **111-File Corpus Noise** column counts findings on a separate private corpus. It does not affect F1. Both timing columns cover the labeled cases.

| Tool | Runnable | Idiomatic F1 (81) | Sealevel F1 (35) | F1 (92) | 111-File Corpus Noise | 92-Case Total | Median/Case |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **SolGuard Rust** (`syn 2.0`) | 92/92 | **100.0%** | **96.3%** | **98.8%** | 6 (147 ms) | 471.99 ms | 4.97 ms |
| **SolGuard Python** (stdlib) | 92/92 | **100.0%** | **96.3%** | **98.8%** | 4 (1.83 s) | 632.17 ms | 6.52 ms |
| Auditware Radar (`3439053`) | 92/92 | 74.7% | 92.9% | 72.9% | 70 (5.82 s) | 44,930.44 ms | 469.01 ms |
| Solana Fender (`v0.5.4`) | 92/92 | 65.9% | 63.4% | 60.6% | 142 (144 ms) | 1,953.37 ms | 20.22 ms |
| Sec3 X-Ray (`v0.0.6`) | 92/92 | 64.5% | 60.9% | 61.5% | Blocked | 82,217.76 ms | 857.06 ms |
| Solsec (`v0.2.1`) | 92/92 | 50.7% | 60.6% | 45.6% | 87 (47 ms) | 4,729.28 ms | 49.50 ms |
| Anchor Sentinel (`v0.5.0`) | 92/92* | 47.5% | 56.4% | 42.7% | 0* (115 ms) | 10,142.11 ms | 113.76 ms |
| Rust `cargo clippy` (`0.1.101`) | 0/92 | Blocked | Blocked | Blocked | Blocked | Blocked | Blocked |

\* Anchor Sentinel used an IDL generated from source. Its corpus loader only read `lib.rs`, so the zero reflects limited coverage. Sec3 needed a Cargo manifest on the private corpus. Clippy needed a full Cargo project with Anchor dependencies. Saved external tool logs predate the polarity fix on the adapted `4-initialization__secure` fixture (see [benchmark/ATTRIBUTION.md](benchmark/ATTRIBUTION.md)).

See [precision, recall and per-tool results](benchmark/external/EXTERNAL_COMPARISON.md), [case logs](benchmark/external/logs/) and [timing details](benchmark/RESULTS.md).

- **Real-World Validation (`8` Public Tier-1 Protocols, `459` `.rs` files, `103,888` LOC):**
  `solguard-ast` (Rust `syn 2.0`, 13 rules) audits all 8 repos (`Paxos`, `Midas`, `Squads v4`, `Jito`, `Marinade`, `Raydium CLMM`, `Orca Whirlpools`, `Drift faucet`) in **`1.17s`** (`261` findings) vs **`44.57s`** in Python 13-rule (`308` findings — **`37.9x` faster**). Release `[profile.release] overflow-checks = true` suppressed `102` Rust / `78` Python `SOL-003` hits (Marinade, Raydium, Midas). Orca keeps `SOL-003` because that workspace sets `overflow-checks = false`. Drift's full **`187`-file / `152,968`-LOC** monorepo still audits in **`1.36s`** (`118` findings, including `19` `SOL-003`). See [`demo_submission/REAL_WORLD_AUDIT_REPORT.md`](demo_submission/REAL_WORLD_AUDIT_REPORT.md).

---

## Running Full Verification

```bash
bash verify.sh
```

On a fresh clone, Cargo builds `rust_engine` when Cargo is installed. The script then runs `py_compile`, the Python unit/CLI/RPC/server-E2E/DX/GPU/Rust-AST suites, the external-benchmark tests, Playwright desktop and mobile UI tests (bundled Chromium, then system `google-chrome`), and the 92-case labeled benchmark gate. An optional private corpus is skipped when absent (`REAL_CORPUS_BENCHMARK_GATE SKIP`). When that directory is present, the gate still requires `<= 8` findings. The gate calls `git`, `node vscode-extension/test/extension.test.js`, and Cargo. Install Git, Node.js, Rust with Cargo, Python 3.11+, Playwright (`python3 -m venv .venv && .venv/bin/python -m pip install playwright`), and Google Chrome or Chromium before running it.

## Public host

[Live Studio](https://solguard.dtmino.com) · [Pitch Deck](https://solguard.dtmino.com/pitch) · [Inspector](https://solguard.dtmino.com/inspector) · [VS Code download](https://solguard.dtmino.com/downloads/solguard-vscode-2.0.0.vsix)

For this candidate, see the [offline release hashes](evidence/local-release.json), run the local server and use the [VSIX in this checkout](vscode-extension/solguard-vscode-2.0.0.vsix?raw=true).

The [public route capture](evidence/public-routes.json) at 2027-01-02T11:36:12Z used `curl --compressed` ([transcript](evidence/transcripts/2027-01-02T113612Z/public-routes-curl.json)). All routes matched the checkout at capture time (`matches_local: true`). The response hashes and sizes were `/` `c6a97a9ef194` (124,711 bytes), `/inspector` `6e64f9f62683` (29,670 bytes), `/pitch` `922b069edcee` (39,787 bytes), `/downloads/solguard-vscode-2.0.0.vsix` `9e1b97bb9674` (101,163 bytes).

Check [current service health](https://solguard.dtmino.com/api/health) for `gpu_triage.ready` before trying GPU triage. CLI static scans work offline.

The 101,163-byte VSIX in this checkout has SHA-256 `9e1b97bb9674c98e9333ce00e3b6c63cd432cbf9fd797beb7382a69cddb31fd9`. The captured VSIX was `9e1b97bb9674` (101,163 bytes). Both servers reject a stale or corrupt package with HTTP 503. The SOL-003 Quick Fix uses `ProgramError::ArithmeticOverflow`. The local gate includes `test_inline_attr_and_compact_arith_fix_previews`.

With curl installed, the first command compares all four public downloads byte for byte with this checkout. The second uses Playwright to test file selection and diff copying at both screen sizes. These checks contact the live deployment and fail if it differs from the corresponding local files.

```bash
SOLGUARD_CHECK_DEPLOYED=1 python3 -m unittest tests.test_readme_links.TestReadmeLinks.test_deployed_assets_match_checkout -v
SOLGUARD_CHECK_DEPLOYED=1 .venv/bin/python -m unittest tests.test_e2e.BrowserJourneys.test_deployed_file_selection_and_wrapped_diffs -v
```

## Honest Scope & License

Static analysis catches high-frequency Anchor vulnerabilities early in IDE and PR workflows; it complements (and does not replace) fuzzing, economic review, and manual security audits before mainnet launch. Released under the [MIT License](LICENSE).

# SolGuard Studio

**Zero-dependency deterministic static security auditor for Solana Anchor (Rust) programs + live Solana Mainnet Beta RPC inspector.**

Built for Solana builders who want fast, install-free PR security checks (`<5ms` per file), SARIF 2.1.0 integration with GitHub Code Scanning, and a local Web Studio — powered strictly by **Python 3.11 standard library** (zero `pip install`, zero external binaries).

---

## Install-Free Quickstart

Requires only **Python 3.11+**.

```bash
git clone <your-repo-url> solguard-stvn
cd solguard-stvn

# List all 10 built-in Solana/Anchor security rules
python3 solguard_cli.py rules

# Scan a single Anchor source file or a full multi-file programs/ directory
python3 solguard_cli.py scan programs/

# Fail CI if any HIGH or CRITICAL finding is detected
python3 solguard_cli.py scan programs/ --fail-on high

# Emit JSON or SARIF 2.1.0 for GitHub Code Scanning
python3 solguard_cli.py scan programs/ --format json
python3 solguard_cli.py scan programs/ --format sarif --output solguard-results.sarif
```

---

## CLI Reference (`solguard_cli.py`)

```text
python3 solguard_cli.py scan <path> [--format text|json|sarif] [--fail-on critical|high|medium|none] [-o FILE]
python3 solguard_cli.py rules [--format text|json]
```

| Option | Values | Default | Description |
| --- | --- | --- | --- |
| `<path>` | file or directory | required | Single `.rs` file or recursive Anchor directory (skips `target/`, `.git/`, `node_modules/`). |
| `--format` | `text`, `json`, `sarif` | `text` | Human-readable report, structured JSON, or OASIS SARIF 2.1.0. |
| `--fail-on` | `critical`, `high`, `medium`, `none` | `none` | Exits with code `1` when any finding meets or exceeds the severity threshold. |
| `-o, --output` | file path | stdout | Writes output directly to a file (creates parent directories automatically). |

Exit codes: `0` (clean / below threshold), `1` (findings met or exceeded `--fail-on`), `2` (invalid arguments or missing target path).

---

## Built-In Security Rules (`SOL-001` – `SOL-010`)

| Rule ID | Severity | Vulnerability Class | What SolGuard Checks |
| --- | --- | --- | --- |
| `SOL-001` | CRITICAL | Missing Signer Verification | `authority`/`admin`/`owner`/`signer`/`payer` declared as `AccountInfo`/`UncheckedAccount` without `Signer<'info>` or `#[account(signer)]`. |
| `SOL-002` | CRITICAL | Missing Ownership / `has_one` Constraint | Mutable `Account<'info, T>` lacking `has_one`, `seeds`, `constraint`, or `init`. |
| `SOL-003` | HIGH | Unchecked Financial Arithmetic | Raw `+`/`-`/`*` assignments on financial variables (`balance`, `amount`, `lamports`, `supply`, `shares`, `total_*`, `reward*`) without `checked_*`/`saturating_*`. |
| `SOL-004` | HIGH | Arbitrary CPI / Program Spoofing | Untyped program `AccountInfo`/`UncheckedAccount` without `address = ...`, or raw `invoke()`/`invoke_signed()` without typed `CpiContext::new`. |
| `SOL-005` | HIGH | Non-Canonical PDA Derivation | `Pubkey::create_program_address` called without `find_program_address`. |
| `SOL-006` | MEDIUM | Unsafe Manual Account Closure | Manual `lamports.borrow_mut() = 0` without `CLOSED_ACCOUNT_DISCRIMINATOR` or Anchor `#[account(..., close = ...)]`. |
| `SOL-007` | MEDIUM | Missing `/// CHECK:` Safety Invariant | `UncheckedAccount` or `AccountInfo` missing a `/// CHECK:` doc comment above the field. |
| `SOL-008` | HIGH | Token-2022 Unsafe Extension / CPI | Unvalidated `TransferHook`/`PermanentDelegate` authority (missing `require!`/`assert!` validation), or `mint_to`/`transfer_checked` CPI without `Program<'info, Token2022>` or `Interface<'info, TokenInterface>`. |
| `SOL-009` | HIGH | Unsafe CPI Signer Propagation | `CpiContext::new_with_signer` / `invoke_signed` targeting an untyped program account, using caller-supplied seed/bump parameters, or missing a canonical `bump`. |
| `SOL-010` | HIGH | PDA Missing `bump` or Seed Collision | `#[account(seeds = [...])]` declared without `bump`, or identical unscoped seeds reused across multiple accounts without an owner/authority key. |

---

## GitHub Action CI Workflow (SARIF 2.1.0)

SolGuard includes a ready-to-use PR & reusable GitHub Actions workflow at [`.github/workflows/solguard-audit.yml`](.github/workflows/solguard-audit.yml).

- Runs `python3 solguard_cli.py scan programs --format sarif` on pull requests touching `*.rs`, `Cargo.toml`, or `Anchor.toml`.
- Uploads SARIF 2.1.0 alerts directly to **GitHub Security -> Code Scanning** via `github/codeql-action/upload-sarif@v3`.
- Enforces configurable `--fail-on` severity thresholds (`high` by default in CI) after uploading SARIF so annotations still appear on failing PRs.

To call it as a reusable workflow from another repository:

```yaml
jobs:
  anchor-security:
    uses: <owner>/solguard-stvn/.github/workflows/solguard-audit.yml@main
    with:
      target_path: programs
      fail_on: high
    permissions:
      contents: read
      security-events: write
      actions: read
```

---

## Local Web Studio (`server.py`)

Launch the local browser interface (pure Python stdlib `ThreadingHTTPServer`, port `9188`):

```bash
python3 server.py
# Open http://127.0.0.1:9188
```

- **Tab 1 — Anchor Static Security Auditor**: Paste Anchor Rust code or compare built-in Vulnerable Vault (`0/100`) vs Hardened Vault (`100/100`) samples with line-by-line remediation.
- **Tab 2 — Live Solana Mainnet Beta RPC Inspector**: Queries live Solana JSON-RPC (`getAccountInfo` with `jsonParsed`) to inspect SPL Token Mints (`mintAuthority`, `freezeAuthority`, supply) and BPF Loader upgrade authorities (`ProgramData`).

---

## Running Tests

```bash
bash verify.sh
```

Runs `py_compile` across all modules and executes the full `unittest` suite (`test_solguard.py` + `test_solguard_cli.py`).

---

## Current Limitations (Honest Scope)

- **Structural Parser vs Full Compiler AST**: `rust_ast.py` is a pure-stdlib comment/string-stripped structural parser (brace-balanced extraction of `#[derive(Accounts)]`, `#[account(...)]`, `pub fn`, CPIs, and PDA seeds). It does not run `rustc`, expand custom procedural macros, or resolve cross-crate type aliases.
- **Static Heuristics Are Not a Full Audit**: SolGuard catches high-frequency Anchor vulnerability patterns early in PRs, but does not replace economic modeling, fuzzing, formal verification, or a manual audit before mainnet launch.
- **Local Web Studio**: `server.py` currently serves locally on `127.0.0.1:9188` rather than a hosted multi-tenant SaaS endpoint.

---

## License

Released under the [MIT License](LICENSE).

## Labeled Accuracy Benchmark (`benchmark/RESULTS.md`)

- **Live HTTPS Demo:** https://solguard.dtmino.com
- **Labeled Suite:** `44` paired insecure/secure Anchor programs (`coral-xyz/sealevel-attacks` + `solguard_extended`) scanned in `112.6 ms`.
- **In-Scope Rules (`SOL-001..SOL-010`, Anchor Idiomatic):** Precision **`92.3%`** | Recall **`80.0%`** | F1 **`85.7%`** (`TP=12, FP=1, FN=3, TN=11`).
- **Full `coral-xyz/sealevel-attacks` (All 11 Attack Classes / 35 Programs):** Transparently includes both in-scope catches and honest out-of-scope / manual-native FP/FN breakdown in [`benchmark/RESULTS.md`](benchmark/RESULTS.md).
- **Production Real Corpus (`111` real Anchor `.rs` files):** Only `3` total advisories (`0` spurious noise on idiomatic Anchor).
- **Reproduce locally:** `python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown`

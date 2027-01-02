# SolGuard Studio VS Code Extension (`solguard-vscode` v2.0.0)

Review Solana Anchor programs in VS Code. Start immediately with Python 3.11+ and the installed extension—zero repository clone or manual `solguard.cliDir` setup required.

## Features
- **Diagnostics on open and save (`SOL-001`–`SOL-013`, Dual Engine):** Automatic scan on open/save of `.rs` files. Default `solguard.engine: "auto"` auto-detects `solguard-ast` (Rust `syn 2.0`) from `PATH`, `~/.cargo/bin`, `~/.local/bin`, `solguard.rustBin`, or the workspace, and seamlessly uses the zero-dependency bundled Python stdlib engine when absent.
- **Version-Checked Quick-Fix Previews (`SOL-001`–`SOL-013`):** Inline `WorkspaceEdit` code actions that upgrade raw `AccountInfo` to `Signer<'info>`, add `has_one = authority`, convert unchecked math to `.checked_sub()/.checked_add()` with `anchor_lang::prelude::ProgramError::ArithmeticOverflow`, enforce canonical PDA `bump`, insert `/// CHECK:` safety invariants, add `constraint = a.key() != b.key()` for duplicate mutable accounts (`SOL-011`), insert `is_initialized` guards (`SOL-012`), and upgrade raw sysvars to typed `Sysvar<'info, T>` (`SOL-013`). Quick Fixes verify document version, audited snapshot text, and `original_lines` before enabling edits—unsaved changes disable stale patches and prompt a re-audit so newer edits are never overwritten.
- **Attack-Path Hover Cards:** Hover any flagged line to inspect the missing Anchor constraint, conceptual 3-step attack path, state impact, and unified diff preview (with stale-audit notices when the file has unsaved edits).
- **Opt-In GPU AI Triage (`$0` API cost, Destination Disclosed):** Trigger `SolGuard: GPU AI Triage` on any finding to review a pre-send confirmation dialog showing the exact destination URL (local `/triage`, local Studio proxy, or remote server) and data scope (`±12` nearby lines vs full audited source file). Cancelling sends zero bytes; confirming opens a rendered triage WebviewPanel separating AI fix guidance from a copy-paste-ready compilable Anchor Rust fix while keeping deterministic diagnostics untouched.

## Install Locally (Zero Config)
```bash
code --install-extension solguard-vscode-2.0.0.vsix
```

The VSIX bundles `auditor.py`, `patch_suggester.py`, `rust_engine_bridge.py`, and `rust_ast.py`, so Python 3.11+ is all you need.

- **Optional Rust `syn 2.0` engine (zero `solguard.cliDir` needed):** Install `solguard-ast` onto `PATH` or `~/.cargo/bin` (`cargo install --git https://github.com/nhatdanhho9-wq/solguard-studio solguard-ast`), or point `solguard.rustBin` at a compiled binary. Run **SolGuard: Select Static Analyzer Engine** to switch between `auto`, `python`, and `rust-syn`.
- **Optional overrides:** Set `solguard.cliDir` only if you want to override the bundled Python modules with a custom checkout. Set `solguard.pythonPath` if Python 3.11+ is unavailable as `python3`.

Open a Rust file and check **Problems**. The extension scans files already open at activation and scans again on open and save. Turn off `solguard.auditOnSave` to scan only on demand with **SolGuard: Audit Active Anchor File**.

## Build & Verify
```bash
npm run compile
npm test
npm run package
```

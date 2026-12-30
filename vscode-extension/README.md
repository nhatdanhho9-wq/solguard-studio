# SolGuard Studio VS Code Extension (`solguard-vscode` v2.0.0)

Instant, zero-friction static security auditing for Solana Anchor (Rust) programs directly inside VS Code.

## Features
- **Real-Time Diagnostics (`SOL-001`–`SOL-013`, Dual Engine):** Automatic scan on open/save of `.rs` files using the compiled Rust `syn 2.0` AST binary (`solguard-ast`) with zero-dependency Python stdlib fallback (`solguard.engine`: `auto` | `rust` | `python`), exact line squiggles, severity levels, and status bar security score (`SolGuard: 100/100 (A+)`).
- **One-Click Quick-Fix Previews (`SOL-001`–`SOL-013`):** Inline `WorkspaceEdit` code actions that upgrade raw `AccountInfo` to `Signer<'info>`, add `has_one = authority`, convert unchecked math to `.checked_sub()/.checked_add()`, enforce canonical PDA `bump`, insert `/// CHECK:` safety invariants, add `constraint = a.key() != b.key()` for duplicate mutable accounts (`SOL-011`), insert `is_initialized` guards (`SOL-012`), and upgrade raw sysvars to typed `Sysvar<'info, T>` (`SOL-013`).
- **Attack-Path Hover Cards:** Hover any flagged line to inspect the missing Anchor constraint, conceptual 3-step attack path, state impact, and unified diff preview.
- **Opt-In Local GPU AI Triage (`$0` API cost):** Trigger `SolGuard: Local GPU AI Triage` on any finding to query a local RTX 3060 / self-hosted triage endpoint without ever affecting deterministic static scans.

## Install Locally
```bash
code --install-extension solguard-vscode-2.0.0.vsix
```

## Build & Verify
```bash
npm run compile
npm test
npm run package
```

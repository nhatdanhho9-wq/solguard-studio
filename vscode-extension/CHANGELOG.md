# Changelog

## 2.0.0
- Packaged `.vsix` release for Superteam Vietnam Winter Challenge (SolGuard Studio v2.0).
- Added Rust/Anchor diagnostics on activation, open and save, Attack-Path hover provider, Quick-Fix `CodeActionProvider` with Anchor-compiled Rust patches (`ProgramError::ArithmeticOverflow`), unified diff preview command, workspace audit command, and `SolGuard: Select Static Analyzer Engine` quick pick.
- Simplified Rust `syn 2.0` engine discovery (`PATH`, `~/.cargo/bin`, `~/.local/bin`, workspace builds, or optional `solguard.rustBin`) without requiring `solguard.cliDir`, with seamless fallback to the bundled zero-dependency Python engine.
- Upgraded Opt-In Local GPU AI Triage to render a native VS Code Webview panel separating AI guidance from verified, copy-paste-ready Rust code blocks, enforce strict HTTP/JSON validation, and display actionable offline guidance.

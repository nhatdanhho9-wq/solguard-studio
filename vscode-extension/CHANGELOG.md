# Changelog

## 2.0.0
- Packaged `.vsix` release for Superteam Vietnam Winter Challenge (SolGuard Studio v2.0).
- Added Rust/Anchor diagnostics on activation, open and save, Attack-Path hover provider, Quick-Fix `CodeActionProvider` with Anchor-compiled Rust patches (`ProgramError::ArithmeticOverflow`), unified diff preview command, workspace audit command, and `SolGuard: Select Static Analyzer Engine` quick pick.
- Simplified Rust `syn 2.0` engine discovery (`PATH`, `~/.cargo/bin`, `~/.local/bin`, workspace builds, or optional `solguard.rustBin`) without requiring `solguard.cliDir`, with seamless fallback to the bundled zero-dependency Python engine.
- Upgraded Opt-In GPU AI Triage to classify local vs Studio server vs remote endpoints, disclose the exact destination URL and data scope (`±12` nearby lines vs full audited file) in a pre-send confirmation modal (cancel sends zero bytes), display accurate Destination/Data Sent badges in the rendered WebviewPanel, enforce strict HTTP/JSON validation, and display actionable offline guidance.
- Hardened Quick-Fix Code Actions and Hover cards to validate document version, audited snapshot text, and `original_lines`, disabling stale patches when unsaved edits exist and offering a one-click re-audit action so newer edits are never overwritten.
- Updated status bar and workspace audit reporting so suppressed `SOL-003` findings (`overflow-checks = true`) are surfaced explicitly as review items instead of `Clean`.

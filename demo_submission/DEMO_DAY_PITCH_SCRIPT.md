# SolGuard Studio v2.0.1 · Three-minute Demo Day walkthrough

[Seven slides](PITCH.md) · [Studio](https://solguard.dtmino.com) · [Review evidence](../evidence/README.md)

## 0:00–0:30 · Problem and solution

A hackathon team changes its Solana program just before a deadline. The reviewer has a short window to decide which lines deserve a closer look. Waiting for a formal review can mean the author has already moved on.

SolGuard brings 13 deterministic checks for Anchor programs into the pull request. The same checks run in a Python engine and a compiled Rust engine built with syn 2.0. Both work offline. A developer reviews each suggested edit and decides whether it fits the program.

## 0:30–1:00 · Try the default example

Open Studio. The Vault example is already loaded. Compare it with **Hardened Vault** and watch the findings change. The account view shows which fields belong to each instruction.

In VS Code, install the extension with Python 3.11+. The package includes the Python engine. On activation it checks the active Rust file immediately and rescans on open and save, populating **Problems** right away with operator-accurate `SOL-003` hints (`checked_sub` vs `checked_add`) and `has_one = authority` for `SOL-002`. The [editor screenshots](../evidence/README.md) show startup diagnostics, Quick Fixes on line 14 and `CloseVault` line 48, and locked `anchor-lang` `0.31.1`/`0.32.1` compile verification.

## 1:00–1:45 · Check the numbers

Open **Head-to-Head Benchmarks**. Start with the public Sealevel set of 35 programs. Both engines scored 96.3% F1, compared with 92.9% for Auditware Radar. SolGuard reported one false positive.

Switch to all 92 cases. F1 is 98.8%. The 81 idiomatic Anchor cases scored 100% F1. These groups overlap. The [report](../benchmark/RESULTS.md) identifies 57 author-written cases and shows the counts behind each result.

The speed measurement comes from a separate run on eight public repositories. Rust took 1.17 seconds and Python took 44.57 seconds across 103,888 lines, a 37.9× speedup. The engines reported different totals, so these timings measure throughput only.

## 1:45–2:25 · Who would use it

Our first users are Solana hackathon builders and small Anchor teams preparing their first release. [Colosseum reported](https://blog.colosseum.com/announcing-the-winners-of-the-solana-cypherpunk-hackathon/) 1,576 projects in one hackathon. That gives us a sense of the builder community. We have no paying-customer estimate.

Developers can try Studio, install the VS Code extension, then bring GitHub Actions and the PR bot into team review. Our 30-day pilot target is five to ten repositories. We will measure how many teams use the checks on a second pull request.

## 2:25–3:00 · Founder fit

You can evaluate @danhsecvn’s security and systems engineering work directly. The two engines, editor extension, review bot and read-only authority inspector are available for inspection. Open the [benchmark records](../benchmark/external/EXTERNAL_COMPARISON.md) to compare results or use the [README](../README.md) to reproduce the 92 cases. No meeting or GPU is required.

## Measurement notes

- Python went from 284 to 221 alerts on Orca after the `#[error_code]` and pinned CPI filters. That run took 29722.47 ms. Rust reported 160 alerts in 468.71 ms. The [timing study](REAL_WORLD_AUDIT_REPORT.md) separates the two runs. Alerts still require review.
- Five external tools produced scores. Clippy was blocked on all 92 cases by missing build dependencies. Anchor Sentinel used a source-projected IDL 0.30. The comparison documents those limitations.

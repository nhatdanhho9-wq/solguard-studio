# SolGuard Studio v2.0 — Race Update #2 (X Thread) & SolanaDevEx Builder Outreach

> Grounded strictly in verified measurements from `benchmark/RESULTS.md`, `demo_submission/real_world_audit_results.json`, `solguard-vscode-2.0.0.vsix`, and live Mainnet RPC probes. Plain founder voice, zero inflated claims.

---

## 1. X Thread Draft (`@danhsecvn` — Race Update #2)

**Tweet 1/4**
Update on SolGuard Studio for @SuperteamVN Winter Challenge.

After mentoring feedback from Kay, we focused v2.0 on three things: accuracy on a larger labeled benchmark, honest real-world testing on live Anchor repos, and smoother daily developer workflow.

Here is what changed and what the numbers show:

**Tweet 2/4**
1) Expanded our open benchmark from 44 to 92 Anchor programs and ran real external tools on the exact same dataset (93/93 raw logs per tool published):
- SolGuard v2.0 Rust syn AST (13 rules): 100.0% P / 100.0% R (F1 100.0%, 472 ms) on all 81 idiomatic cases; 96.3% F1 on 35 Sealevel (TP=13 FP=1 FN=0 TN=21)
- SolGuard Python stdlib (13 rules): 100.0% P / 100.0% R (F1 100.0%, 632 ms; up from 85.7% in v1.0); same 96.3% F1 on 35 Sealevel
- Auditware Radar: 74.7% F1 idiomatic; 92.9% F1 on 35 Sealevel (TP=13 FP=2). SolGuard leads that slice. Radar still ships 45 DeFi templates
- Solana Fender: 65.9% F1 | Sec3 X-Ray: 64.5% F1 (100% P / 47.6% R) | Solsec: 50.7% F1
- Anchor Sentinel: 47.5% F1 across 92/92 via source-projected IDL 0.30 (still exits on raw `.rs` without `target/idl/*.json`)

On 111 real Anchor files (Paxos + Midas): SolGuard emits 4–6 findings vs 70 (Radar), 87 (Solsec), and 142 (Fender).

**Tweet 3/4**
2) We audited 8 public Solana repos (Paxos, Midas, Squads v4, Jito Restaking, Marinade, Raydium CLMM, Orca Whirlpools, Drift faucet) — 459 Rust files, 103,888 LOC — and triaged actual lines:
- Paxos: 0 findings (13 ms Rust syn)
- Midas: 3 Python / 3 Rust findings (2 real Token-2022 `PermanentDelegate`/`TransferHook` advisories; `SOL-003` cleared because `[profile.release] overflow-checks = true`)
- Marinade + Raydium: same policy cleared 38+39 Python and 84+15 Rust `SOL-003` hits. Orca sets `overflow-checks = false`, so its 7 Python / 22 Rust `SOL-003` hits stay.
- Orca: caught `SOL-008` FPs on `#[error_code]` enum names + pinned `system_instruction` `SOL-004` FPs, patched both engines, and cut findings from 284 -> 160 (-43.7%).

Rust `syn 2.0` audits all 103.8k LOC in 1.17s (261 findings, 37.9x faster than Python's 308) and runs a full 13-rule audit on Drift's 152.9k LOC monorepo in 1.36s (118 findings, 19 of them `SOL-003` because Drift does not set release overflow-checks).

**Tweet 4/4**
3) Developer workflow upgrades:
- Packaged VS Code extension (`.vsix`) with live diagnostics, Attack-Path hover cards, and 1-click Rust quick-fixes
- CLI `--fix-preview` unified diffs, SARIF 2.1.0, pre-commit hook, and GitHub PR inline comment bot
- Live Mainnet Token-2022 & ProgramData inspector (verified live on PYUSD with 8 extensions & Jupiter v6)

If you are building an Anchor program and want a quick PR security check, DM or reply with your repo—happy to run it and compare notes.

---

## 2. `SolanaDevEx` Builder Outreach Post (Telegram / Discord / Forum)

**Title:** Looking for 5–10 Anchor teams to test SolGuard Studio v2.0 (free static security checks + VS Code `.vsix`)

Hi builders,

We are building **SolGuard Studio** during the Superteam Vietnam Winter Challenge—a lightweight static security checker and Mainnet authority inspector for small Solana/Anchor teams who want fast PR feedback before paying for a full audit.

What works today:
- **Zero-dependency CLI & GitHub Action** (`SOL-001`..`SOL-013`: missing Signer, missing `has_one`/PDA binding, unchecked arithmetic, arbitrary CPI, non-canonical PDA bump, manual close revival, Token-2022 extensions, CPI signer propagation, duplicate mutable accounts, reinitialization, sysvar spoofing) with OASIS SARIF 2.1.0, `--engine rust-syn`, and unified Rust `--fix-preview` patches.
- **Packaged VS Code extension (`.vsix`)** showing inline warnings, Attack-Path explanations, and quick-fix diffs on save.
- **Live Mainnet RPC Inspector** for SPL / Token-2022 mint extensions and BPF Loader v3 upgrade authorities.
- **Public 92-case head-to-head benchmark + 8-repo real-world triage** comparing SolGuard (Rust `syn 2.0` + Python stdlib) directly against Sec3 X-Ray, Auditware Radar, Solana Fender, Solsec, and Anchor Sentinel, plus line-by-line FP triage on Paxos, Midas, Squads v4, Jito, Marinade, Raydium, Orca, and Drift.

We want feedback from teams actively writing Anchor programs:
1. Does the GitHub Action or `.vsix` catch anything useful in your current PRs?
2. Which false positives annoy you most on your real codebase so we can fix them in the Rust `syn` AST engine?

Drop a public repo link or reach out directly—we will run a scan, share the full Markdown/SARIF report, and patch any FP you hit.

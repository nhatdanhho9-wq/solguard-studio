# Benchmark Dataset Attribution

- `benchmark/cases/sealevel_attacks/*`: Adapted from `coral-xyz/sealevel-attacks` (https://github.com/coral-xyz/sealevel-attacks), licensed under Apache-2.0.
  - The adapted `4-initialization__secure` rejects `user.discriminator == true` before assigning authority. The earlier fixture inverted the condition. Its original branch is a negative control in `tests/test_sol012_guards.py`. The case count and labels are unchanged. External tool logs predate this correction.
- `benchmark/cases/solguard_extended/*`: Minimal paired Anchor insecure/secure cases authored for SolGuard Studio (MIT License) covering missing `has_one` (`SOL-002`), arithmetic overflow (`SOL-003`), Token-2022 extensions (`SOL-008`), CPI signer propagation (`SOL-009`), and PDA bump/seed constraints (`SOL-010`).
- `benchmark/cases/solguard_v2/*`: 20 additional paired cases (MIT) added 2026-12-30 for compound arithmetic, Anchor `close` true-negatives, discriminator-without-force-defund, mint-scoped PDA signer seeds, and signer / CPI / bump controls.

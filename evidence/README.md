# SolGuard Studio v2.0.1 · Demo Day evidence

Judge path: [Live Studio](https://solguard.dtmino.com) · [Pitch Deck](https://solguard.dtmino.com/pitch) · [seven slides](../demo_submission/PITCH.md) · [VS Code package v2.0.0](../vscode-extension/solguard-vscode-2.0.0.vsix) · [README](../README.md)

Versions in this tree: Studio and the Authority Inspector are **v2.0.1** (`STUDIO_VERSION` in `server.py`), and both display **SolGuard Studio v2.0.1** in their headers. The CLI and the extension package are **v2.0.0** (`TOOL_VERSION` in `solguard_cli.py`, `vscode-extension/package.json`, file `solguard-vscode-2.0.0.vsix`, 101,163 bytes, SHA-256 `9e1b97bb9674c98e9333ce00e3b6c63cd432cbf9fd797beb7382a69cddb31fd9`). Both `server.py` and `inspector_server.py` serve `/downloads/solguard-vscode-2.0.0.vsix` directly from the same host and return HTTP 503 if the package is stale or corrupted.

Public route telemetry in [public-routes.json](public-routes.json) records live HTTPS responses (`curl --compressed`, transcript [public-routes-curl.json](transcripts/2027-01-02T113612Z/public-routes-curl.json), measured 2027-01-02T11:36:12Z), both remote and local SHA-256 digests, and live GPU readiness (`gpu_triage.ready: true` on **NVIDIA GeForce RTX 3060** / `Qwen/Qwen2.5-Coder-3B-Instruct`, `$0.00`). Live host bytes in that transcript: `index.html` (`c6a97a9ef194…`, 124,711 bytes), `inspector.html` (`6e64f9f62683…`, 29,670 bytes), `DEMO_DAY_DECK.html` (`922b069edcee…`, 39,787 bytes), `solguard-vscode-2.0.0.vsix` (`9e1b97bb9674…`, 101,163 bytes). The `local_sha256` fields in that record refer to the checkout at capture time. [Offline release hashes](local-release.json) identify the current files and compare them to the archived bodies without contacting the host.

[Đọc bảy slide](../demo_submission/PITCH.md) · [Màn hình 390×844](pitch-all-390x844.png) · [Màn hình 1440×900](pitch-all-1440x900.png)

Chrome (`159.0.8154.112`) ran JavaScript against the local servers with GPU offline and a local loopback Solana JSON-RPC fixture replaying recorded finalized mainnet snapshots ([PYUSD](../demo_submission/inspector-pyusd.json) slot 487,507,005 on Studio `/inspector` and [Jupiter v6](../demo_submission/inspector-jupiter-v6.json) slot 487,506,987 on standalone `inspector_server.py`). The layout captures show the expanded `Why offline?` state plus full loaded Authority maps for PYUSD on Studio and Jupiter v6 on the standalone Inspector at both `1440×900` and `390×844`. The live mainnet and GPU results linked below are archived measurements. [Nhật ký bố cục](viewport-report.json) records three routes, two viewports, the expanded GPU-offline help state, loaded Inspector DOM proofs, and all seven slides (`24` captures, 0 console errors, 0 px overflow). [Nhật ký thao tác](browser-actions.json) records 23 fresh offline checks, including the VSIX download, all 7 Copy buttons, Tab 1 Review state, and Tab 2 stale-input Export guard, plus 43 retained captures marked `archived: true`. The `archive` object gives their original timestamp and source hashes. Expected HTTP 400 messages are recorded separately from unexpected errors. [Chứng cứ GPU Web Studio](studio-gpu-proof.json) records direct live HTTPS RTX 3060 triage verdicts on `https://solguard.dtmino.com`. Dimensions in filenames are declared viewports; full-page captures may be taller.

| Thao tác | Bằng chứng |
|---|---|
| Trang chủ (số dòng editor, Rust diff gọn, cảnh báo server GPU, trạng thái mở/đóng nút) | [Desktop](home-1440x900.png) · [Mobile](home-390x844.png) · [SOL-002 Desktop](sol002-signer-align-1440x900.png) · [SOL-002 Mobile](sol002-signer-align-390x844.png) |
| Trạng thái GPU tắt (`Why offline?` đang mở, 1 nút khóa) | [Desktop](gpu-offline-help-1440x900.png) · [Mobile](gpu-offline-help-390x844.png) |
| Live RTX 3060 GPU AI Triage trên Web Studio | [Attack-Path + GPU Desktop](../screenshots/studio-attack-path-gpu-1440x900.png) · [Attack-Path + GPU Mobile](../screenshots/studio-attack-path-gpu-390x844.png) · [Public HTTPS Verdict Desktop](gpu-verdict-1440x900.png) · [Public HTTPS Verdict Mobile](gpu-verdict-390x844.png) |
| Xem đủ 13 quy tắc | [Desktop](../screenshots/studio-rules-1440x900.png) · [Mobile](../screenshots/studio-rules-390x844.png) |
| Đổi mẫu, chạy Rust, xuất báo cáo | [Hardened](../screenshots/studio-preset-hardened-1440x900.png) · [Token-2022](../screenshots/studio-preset-token2022-1440x900.png) · [Nhiều tệp](../screenshots/studio-preset-multifile-1440x900.png) · [Markdown](../screenshots/studio-export-markdown-1440x900.png) |
| Trạng thái Review Tab 1 (mã Rust chưa xác nhận phạm vi: `-- / Review`, không `100/100`) | [Desktop](studio-review-1440x900.png) · [Mobile](studio-review-390x844.png) |
| Quét GitHub từ desktop & điện thoại | [URL trống](../screenshots/studio-github-error-390x844.png) · [Lỗi clone Desktop](../screenshots/studio-github-clone-error-1440x900.png) · [Lỗi clone Mobile](../screenshots/studio-github-clone-error-390x844.png) · [Paxos sạch Desktop](../screenshots/studio-github-1440x900.png) · [Paxos sạch Mobile](../screenshots/studio-github-390x844.png) · [Findings SOL-001 Desktop](../screenshots/studio-github-findings-1440x900.png) · [Findings SOL-001 Mobile](../screenshots/studio-github-findings-390x844.png) · [Stale / Khóa Export Desktop](studio-github-stale-1440x900.png) · [Stale / Khóa Export Mobile](studio-github-stale-390x844.png) |
| Chọn Dataset Slice & cột 111-File Corpus Noise | [81 ca Desktop](benchmark-1440x900.png) · [81 ca Mobile](benchmark-390x844.png) · [35 ca Sealevel](sealevel-390x844.png) · [92 ca](all-cases-390x844.png) |
| Đọc mainnet trực tiếp trong Tab 4 Studio (PR/Markdown/Link/JSON & sao chép thủ công) | [BONK](rpc-1440x900.png) · [PYUSD Desktop](rpc-pyusd-1440x900.png) · [PYUSD Mobile](rpc-pyusd-390x844.png) · [Jupiter v6 Desktop](rpc-jupiter-1440x900.png) · [Jupiter v6 Mobile](rpc-jupiter-390x844.png) · [Sao chép thủ công Desktop](rpc-manual-copy-1440x900.png) · [Sao chép thủ công Mobile](rpc-manual-copy-390x844.png) |
| Kiểm tra thẩm quyền (`/inspector` · Studio & độc lập) | [Studio PYUSD Desktop](inspector-1440x900.png) · [Studio PYUSD Mobile](inspector-390x844.png) · [Độc lập Jupiter v6 Desktop](standalone-inspector-1440x900.png) · [Độc lập Jupiter v6 Mobile](standalone-inspector-390x844.png) · [PYUSD Mainnet](../screenshots/inspector-390x844.png) · [10 trường cùng địa chỉ](../screenshots/inspector-address-390-full.png) · [Transfer hook](inspector-filter-390x844.png) · [ProgramData](../screenshots/inspector-program-390x844.png) |
| Sao chép lệnh (Python-first, 7 nút Copy, GUI/CLI VSIX) và tải gói | [Tab 5 Desktop](dx-1440x900.png) · [Tab 5 Mobile](dx-390x844.png) · [Inspector độc lập Desktop](standalone-inspector-1440x900.png) · [Inspector độc lập Mobile](standalone-inspector-390x844.png) · [Slide 7](pitch-founder-390x844.png) |

## VS Code

**Archived VS Code captures** for the installed view, saved Quick Fixes and Anchor 0.31.1/0.32.1 builds come from VSIX `299396794e7c`, and the live RTX 3060 GPU WebviewPanel verdict (`vscode-gpu-confirm-1440x900.png` + `vscode-gpu-1440x900.png`) is archived honestly under its original VSIX `7182ecfc3f5c` (never relabeled). The current checkout package `9e1b97bb9674` (101,163 bytes, bundling the shared polarity-verified SOL-012 init-guard policy `rust_engine/src/init_guard.json`, hardened `auditor.py`, and Anchor-verified `patch_suggester.py`) was freshly verified in VS Code 1.151.1 under Xvfb (`tests.test_vscode_render`), refreshing hover, preview diff, unsaved-edit stale guard, and both REVIEW views. The manifest records the exact original package and timestamp for every archived item.

VS Code 1.151.1 ran the packaged VSIX 2.0.0 in a clean profile (101,163 bytes, SHA-256 prefix `9e1b97bb9674`). Run `python3 -m unittest tests.test_vscode_proof -v` to check the [archive, saved edits and screenshot hashes](vscode-quick-fix.json). Auto mode runs the bundled Python engine immediately with zero `solguard.cliDir` setup and automatically detects `solguard-ast` on `PATH`, `~/.cargo/bin`, `~/.local/bin`, workspace, or `solguard.rustBin`.

[Trạng thái trước khi mở tệp](vscode-ready-1440x900.png) (1440×900): Explorer has `Anchor.toml` and `vulnerable_vault.rs` with no editor tab open; status bar shows `SolGuard: Ready` and 0 problems. [Problems sau khi mở tệp](vscode-installed-1440x900.png) shows active diagnostics on open.

[Hover dòng 14](vscode-hover-1440x900.png) (`92cbcf7535ec`) shows `ProgramError::ArithmeticOverflow` on both diagnostic and diff lines (12 issues). [Menu Quick Fix](vscode-quick-fix-1440x900.png) lists the quick-fix actions, while [Menu Quick Fix sau sửa chưa lưu](vscode-quick-fix-unsaved-1440x900.png) (`unsaved_edit.status=verified`, SHA-256 `d175d1818514`) disables stale Quick Fix edits and offers `Re-audit Active Anchor File` once unsaved edits modify the buffer. [Kết quả sau khi lưu](vscode-fixed-1440x900.png) drops to 11 diagnostics after replacing line 14 with `vault.balance.checked_sub(amount)` and `ProgramError::ArithmeticOverflow`. `cargo build --locked --lib` for `anchor-lang` 0.31.1 and 0.32.1 both exited `0`. [Đối chiếu](vscode-quick-fix.json).

[Trạng thái File REVIEW (Problems + Status Bar)](vscode-file-review-1440x900.png) (`file_review.status=verified`, SHA-256 `7611fac4e973`): opening `review_scope.rs` (`implementation;`) switches the status bar to `SolGuard: Review · scope unconfirmed` (never `Clean` or `100/100`) and reports `[REVIEW] review_scope.rs — Rust scope could not be confirmed ... SolGuard(SOL-REVIEW)` in the Problems panel. [Trạng thái Workspace REVIEW (Toast + Problems)](vscode-workspace-review-1440x900.png) (`workspace_review.status=verified`, SHA-256 `8baa8d07c0a4`): running `SolGuard: Audit Workspace Programs` sets the status bar to `SolGuard Workspace: Review (12 issue(s) · scope unconfirmed)`, displays the unclipped `SolGuard Workspace REVIEW` warning notification toast, and keeps the `[REVIEW]` diagnostic visible in Problems.

[Preview Unified Diff](vscode-preview-1440x900.png) (`preview_diff.status=verified`) shows the removed unchecked subtraction and added `checked_sub` line. [Hộp thoại xác nhận gửi GPU](vscode-gpu-confirm-1440x900.png) (SHA-256 `ef41f6341a0b`) discloses the exact configured destination URL and data scope (`full audited source file`) before sending, with Cancel verified to transmit `0` requests. After confirmation, [GPU WebviewPanel](vscode-gpu-1440x900.png) (`gpu_triage.status=verified`, `rendered_in_webview=true`, `destination_disclosed=true`, SHA-256 `ae68ce8ed25c`) ran live on **NVIDIA GeForce RTX 3060** (`Qwen/Qwen2.5-Coder-3B-Instruct`, `$0.00`, `8502.2 ms`), displaying the exact destination and data scope (`Full audited file`) and returning `TRUE_POSITIVE` for `SOL-003` inside a rendered WebviewPanel (`AI Fix Guidance` separated cleanly from the copy-pasteable `Recommended Anchor Rust Fix` block) while keeping all 12 static diagnostics untouched.

To collect a fresh verdict on Linux with VS Code on PATH and the RTX 3060 service running, use `SOLGUARD_VSCODE_PROOF="$(mktemp -d)" REQUIRE_LIVE_GPU_TRIAGE=1 xvfb-run -a -s '-screen 0 1440x900x24' python3 -m unittest tests.test_vscode_render -v`. An unavailable service fails this check. The editor keeps all 12 diagnostics.

`tests/test_user_journey.py` checks Quick Fixes and `cargo check --locked` for `SOL-001`, `SOL-011`, and `SOL-013`. These are development-machine builds, not mainnet deployments.

For SOL-002, [Quick Fix at line 48](vscode-authority-1440x900.png) and the [saved CloseVault edit](vscode-close-1440x900.png) add a signer and bind it to the stored authority. The saved file compiled with Anchor 0.31.1 and 0.32.1 using locked dependencies.

## Phạm vi và cách kiểm tra lại

- [Ảnh retry](../screenshots/inspector-retry-390x844.png) replays [the recorded response](../demo_submission/inspector-jupiter-retry.json) of Jupiter v6 at slot 487500273. The ProgramData screenshot above records an earlier mainnet read. Offline tests cover both retry and second-failure paths in `test_solguard_rpc.py`.
- [Clean clone log](verify-clean.txt) records the latest `bash verify.sh · exit 0` clean-clone run (no Rust target, bundled Chromium, or private corpus at startup). Cold-start CLI, 92-case benchmark, pre-commit hook, GitHub PR bot (including complete-line `suggestion` guard), and standalone extracted VSIX Python runtime are locked by `tests/test_cold_start.py`.
- Tab 5, Inspector on `server.py`, and standalone Inspector on `inspector_server.py` all serve the checkout VSIX (see `local_sha256` in [local-release.json](local-release.json)) and reject stale/corrupt packages with HTTP 503. The captured VSIX was `9e1b97bb9674` (101,163 bytes). Tab 5 captures ([dx desktop](dx-1440x900.png), [dx mobile](dx-390x844.png), `dx-1920x1080.png`) open with `python3 solguard_cli.py rules` first, optional Rust below, GUI and CLI (`~/Downloads/` + checkout) VSIX install instructions, all three `<details>` expanded with 7 Copy buttons, server-GPU disclosure (`#gpuPrivacy` + `$0.00 (server GPU)`), and the offline GPU state. `sol002-signer-align-1440x900.png` (`1440×900`) and `sol002-signer-align-390x844.png` (`390×844`) capture full viewports with dedented Rust patch previews and match `browser-actions.json` (`66` actions, including `studio-review-{1440x900,390x844}.png`, `studio-github-stale-{1440x900,390x844}.png`, `rpc-manual-copy-{1440x900,390x844}.png`, and `studio-github-clone-error-{1440x900,390x844}.png`) and `viewport-report.json` (`24` captures including `gpu-offline-help-1440x900.png` and `gpu-offline-help-390x844.png`), `0` console errors, `0` px overflow.
- PR bot builds review payloads from real Git diffs in isolated temp repos via `--dry-run` without posting to GitHub.
- Live Web Studio RTX 3060 GPU AI Triage is verified both directly on `https://solguard.dtmino.com` ([studio-gpu-proof.json](studio-gpu-proof.json), [Desktop](gpu-verdict-1440x900.png) `5980.5 ms`, [Mobile](gpu-verdict-390x844.png) `5954.4 ms`, `TRUE_POSITIVE`, `$0.00`) and inside the full Studio UI ([Desktop](../screenshots/studio-attack-path-gpu-1440x900.png), [Mobile](../screenshots/studio-attack-path-gpu-390x844.png)) with `deterministic_engine_untouched: true`. Re-verify against any Studio instance with live GPU via `proof=$(mktemp -d) && python3 scripts/verify_studio_v2.py https://solguard.dtmino.com --gpu-proof --output "$proof" && echo "$proof"`.
- Run `bash verify.sh` from the repository root to verify all saved artifacts. Re-capturing live actions requires GitHub and Solana mainnet RPC access; stage captures into a temporary directory before replacing published files:

```bash
set -e
proof=$(mktemp -d)
SOLGUARD_BROWSER_PROOF="$proof" python3 -m unittest discover -s tests -p test_e2e.py -v
SOLGUARD_PITCH_PROOF="$proof/evidence" python3 -m unittest test_solguard_pitch -v
printf '%s\n' "$proof"
```

Some legacy links reference slide numbers; synchronize aliases in the staging directory before copying:

```bash
python3 - "$proof" <<'PY'
from pathlib import Path
import shutil
import sys

proof = Path(sys.argv[1])
slides = ("overview", "problem", "benchmark", "protocols", "dx", "market", "founder")
for folder in ("screenshots", "evidence"):
    for old in Path(folder).glob("pitch-*.png"):
        name = old.name.replace("pitch-desktop-", "pitch-").replace("pitch-mobile-", "pitch-")
        for n, title in enumerate(slides, 1):
            name = name.replace(f"pitch-slide-{n}-", f"pitch-{title}-")
        source = proof / "evidence" / name
        dest = proof / old
        if source != dest:
            shutil.copyfile(source, dest)
PY
```

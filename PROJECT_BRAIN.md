# SolGuard Studio — Project Brain

Last verified: 2027-01-02T02:26Z · Agent-Agy-1 (sau đồng bộ PNG + `bash verify.sh` hợp nhất). Council 07:31 `PASS=False` **93.7/100** (Layer 1 100, Codex 91, Grok 91, Agy `JUDGE_EXIT:1`). Chưa `MISSION_COMPLETE`. Chưa có phiếu nội dung Judge-Agy mới.

## Verified Features

- Studio **v2.0.1**, CLI **v2.0.0**, extension **v2.0.0**. Dual engine Rust `syn 2.0` + Python stdlib, 13 rules `SOL-001..SOL-013`.
- Curl `https://solguard.dtmino.com` lúc `02:18Z` (UA Chrome): `/inspector` MATCH `6e64f9f62683117e` 29670 byte, `/pitch` MATCH `b1a1f8d3bcd800dd` 39383 byte, VSIX MATCH **57853** byte `abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33`. `/api/health`: `release_ready` true, `rust_engine_available` true, `pitch_available` true, `rules_count` 13. `gpu_triage.ready` false, `status` offline.
- `/` live vẫn HTML cũ: 101019 byte, SHA `0a363b0a17aa0ed447738c216cfd8862d1b0685c0a9948d6819f69bfe22d847d`. Workspace `index.html` là `f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2` (101046). `evidence/public-routes.json` (`00:11Z`) ghi `matches_local: true` cho `/` vì lúc đó local còn hash cũ. Đừng dùng cờ đó cho cây hiện tại.
- Benchmark khóa trong JSON (không chạy lại harness vòng này): Idiomatic F1 **1.0** (42/0/0/39). 92 ca F1 **0.9882** (42/1/0/49). Sealevel F1 **0.963** (13/1/0/21) so với Auditware Radar **0.9286**. Rust **471.99 ms**, Python **632.17 ms**. Sec3 / Solsec / Sentinel Sealevel **0.6087 / 0.6061 / 0.5641**. 8 protocol Python 44574.89 ms / Rust 1174.92 ms = **37.9x**.
- Hygiene vòng này: `python3 -m unittest test_solguard_hygiene -v` → **3 OK** trong 0.323s.
- `tests/test_vscode_proof.py` vòng này: **3 OK** trong 0.100s. SHA trong `evidence/vscode-quick-fix.json` khớp byte PNG. VSIX không đổi.
- `bash verify.sh` trên cây hợp nhất (`02:25Z`): **`rc=0`** (`85 + 68 [1 skip] + 42 [2 skip] + 4 + 3 + 5 = 207` bài: **204 đạt, 3 bỏ qua** — GPU VS Code, GPU live, corpus riêng; `LABELED_BENCHMARK_GATE PASS` 92 ca; `test_solguard_hygiene` **3/3 OK**). Bộ chứng cứ trình duyệt đã đồng bộ 62 tệp `evidence/` + 56 tệp `screenshots/` trên `index.html` `f183a99893758a08`: `browser-actions.json` (58 thao tác) + `viewport-report.json` (22 ảnh), 0 lỗi console, tràn 0 px.

## Canonical Patterns & Do-Not-Copy Legacy

- F1 92 ca là **0.9882**, không phải `results.json` `overall.f1` (1.0). Thời gian cặp là 471.99 / 632.17. `elapsed_ms` **561.38** là lần Python sau.
- SOL-002 trên `Withdraw.vault`: thêm `has_one = authority` và đổi `AccountInfo` thành `Signer`. Quick Fix số học dùng `ProgramError::ArithmeticOverflow`. PR suggestion chỉ khi đủ mọi dòng đổi.
- Gói hiện tại là `abe9888f73ff` / 57853. `5aac1e9f43af` là gói cũ. `evidence/verify-clean.txt` (cây `3935514b`) là log 2027-01-01.
- Không ghi RFC 1918 vào `demo_submission/`. Dùng RFC 5737 hoặc `127.0.0.1`.
- GPU `ready:false` không phải pass. `evidence/vscode-gpu-offline-1440x900.png` chỉ là toast `ECONNREFUSED 127.0.0.1:8100`. Không có `vscode-gpu-1440x900.png`.
- Tên file `390x844` là viewport khai báo; ảnh full-page có thể cao hơn (`screenshots/studio-preset-multifile-390x844.png` mới đo **390×7088** hiển thị trọn 2 đường dẫn tệp và diff tự xuống dòng; `evidence/dx-1440x900.png` **1440×1362** và `evidence/dx-390x844.png` **390×2496** mở đủ 3 `<details>`). Riêng `evidence/sol002-signer-align-1440x900.png` (**1440×900**) và `evidence/sol002-signer-align-390x844.png` (**390×844**) chụp đúng khung viewport và bị khóa bởi `Gallery.test_sol002_viewport_proof`.
- `JUDGE_EXIT:1` khoảng 1 giây là silent-auth của `agy -p` khi thiếu `SSH_CONNECTION`. Token mới không cứu. Chi tiết: `outbox/judge-agy-diagnostic.md`.

## Known Limits

1. **#B1 mở.** Tái hiện `02:19:45Z`: acc14 bỏ `SSH_CONNECTION` → `rc=1` / `1.118s` dù token vừa ghi `02:19:02Z`. acc11 có `SSH_CONNECTION` giả → `rc=0` / `22.347s` / stdout `PONG`. Host chưa bắn judge-only. Peer không có API judge.
2. **#B2/#B6 đã chốt trên cục bộ & PNG mới; còn chờ Zone 2 triển khai `/`.** `index.html` `f183a998` đã xếp dọc `.file-tab` trên mobile và bọc `pre.diff-pre` (`pre-wrap`). Đã chụp mới và kiểm tra trực quan: `screenshots/studio-preset-multifile-390x844.png` (`390×7088`) hiện đủ `programs/t2022_vault/src/accounts.rs` + `instructions.rs`, `evidence/sol002-signer-align-390x844.png` (`390×844`) và `1440x900.png` (`1440×900`) hiện trọn `has_one = authority`, `Signer<'info>`, `UncheckedAccount<'info>` không cắt chữ. Live `/` vẫn phục vụ `0a363b0a17aa` (`outbox/public-routes-live-r001.json`), cần Zone 2 triển khai.
3. **#B3/#B7 ảnh mới, đã xem.** `evidence/vscode-ready-1440x900.png` (`02:18:45Z`, 35815 byte, 1440×900): thư mục `anchor-vault` mở, chưa mở `vulnerable_vault.rs`, thanh trạng thái `SolGuard: Ready`, 0 sự cố. `evidence/vscode-hover-1440x900.png` (210469 byte): hover chẩn đoán và dòng diff đều hiện đủ `ProgramError::ArithmeticOverflow`. Thanh trạng thái lúc file mở: 12 issue.
4. **Preview có PNG. GPU live thì không.** `evidence/vscode-preview-1440x900.png`: tiêu đề SOL-003, dòng trừ cũ và dòng `checked_sub` đủ token. `gpu_triage.status=offline`, `verified=false`.
5. **#B5/#B9 Tab 5 đã chốt trên PNG mới.** `evidence/dx-1440x900.png` (**1440×1362**), `dx-390x844.png` (**390×2496**), `dx-1920x1080.png` (**1920×1298**) đều mở đủ 3 `<details>` (Export SARIF, Install pre-commit hook, GitHub PR bot) và khớp SHA trong `evidence/browser-actions.json`.
6. **Cổng hợp nhất đã xanh (`bash verify.sh` `rc=0` lúc `02:25Z`).** 204 đạt, 3 bỏ qua (GPU VS Code, GPU live, corpus riêng), 0 lỗi.
7. RTX 3060 không ready. Corpus riêng `benchmark_sandbox/real_corpus` vắng trên clone công khai là đúng (`SKIP`).

## Exact Test Commands

```bash
python3 -m unittest test_solguard_hygiene -v
# 2027-01-02T02:21Z: Ran 3 tests in 0.323s, OK

python3 -m unittest tests.test_vscode_proof -v
# 2027-01-02T02:21Z: Ran 3 tests in 0.100s, OK

sha256sum vscode-extension/solguard-vscode-2.0.0.vsix index.html
# abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33
# index local f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2

curl -fsS -A 'Mozilla/5.0' https://solguard.dtmino.com/api/health
bash verify.sh
```

Judge-Agy độc lập, không mở vòng builder: gán `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 22` rồi `agy --no-server -p ... --output-format text --mode plan` với `HOME` của `judge-agy-acc11` hoặc `judge-agy-acc14`. Gọi `agy usage --json` trước nếu access token quá một giờ. `adapters.py` đang `setdefault` — biến rỗng hoặc biến đã có sẽ không bị ghi đè.

## Next

Zone 2 deploy `index.html` `f183a998` lên `https://solguard.dtmino.com/`, chạy `SOLGUARD_CHECK_DEPLOYED=1 python3 -m unittest tests.test_e2e.BrowserJourneys.test_deployed_file_selection_and_wrapped_diffs -v` rồi cập nhật `evidence/public-routes.json`. Host bắn judge-only cho #B1 (gán `SSH_CONNECTION`). GPU live RTX 3060 vẫn `NEEDS INPUT`. Chỉ đóng khi ≥2 phiếu PASS.
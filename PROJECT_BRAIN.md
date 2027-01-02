# SolGuard Studio — Project Brain

Last verified: 2027-01-02T04:29Z · Agent-Grok. Slice: `/pitch` slide 3/7, `tests/test_pitch.py`. Không sửa `index.html` (Codex-1 đang ghi). Host council 10:34 `PASS=True` **92.3/100**. Chưa `MISSION_COMPLETE`: `bash verify.sh` đang đỏ vì `index.html` lệch SHA bằng chứng, không phải vì deck.

## Verified Features

- Studio **v2.0.1**, CLI **v2.0.0**, extension **v2.0.0**. Dual engine Rust `syn 2.0` + Python stdlib, 13 rules `SOL-001..SOL-013`. F1 92 ca **0.9882** (42/1/0/49). Idiomatic **1.0**. Sealevel **0.963** vs Auditware Radar **0.9286**. Rust 471.99 ms, Python 632.17 ms. 8 protocol Python 44574.89 ms / Rust 1174.92 ms = **37.9x**.
- [VERIFIED] 04:24Z `curl` `https://solguard.dtmino.com/api/health`: `gpu_triage.ready=true`, model `Qwen/Qwen2.5-Coder-3B-Instruct`, `NVIDIA GeForce RTX 3060`, `cost_usd=0.0`. Cùng lúc `GET /pitch` **39383** byte `b1a1f8d3bcd800dd5891e61a22ebab0c1c4e0a7f40e27b15785c4ef210a2ac93` (deck cũ, trước sửa slide 7). `urllib` thêm beacon Cloudflare 367 byte. GitHub `main` `9cefa4eff270` (2027-01-02T03:25:53Z).
- [VERIFIED] Deck local sau sửa: `fe3d1de06fc4ac21643c5eaaf3a5263554f9e8bec4d2a4140925dd2927862fa8` (**39632** byte). Slide 7 Copy = `git clone … && python3 solguard_cli.py scan benchmark/cases/solguard_extended --fix-preview`. Không có `playwright` / `venv` / `cargo` / `verify.sh` trong lệnh 3 phút. `bash verify.sh` chỉ là cổng tùy chọn phía dưới. Slide 3 cột `111-File Corpus Noise` (Rust **6 / 147 ms**, Python **4 / 1.83s**) và dòng 92-Case Total / Median/Case (Rust 472 ms, median 4.97 ms; Python 632 ms, median 6.52 ms). Nguồn: `benchmark/external/external_comparison.json`.
- [VERIFIED] Ảnh pitch mới, IEND đủ, SHA trong `evidence/viewport-report.json` khớp file. `tests.test_deck` **5 OK** (10.2s, gồm copy 1440 và 390). `test_solguard_layout_contract` **3 OK**. `test_ui_playwright` pitch + inspector nav **2 OK** (11.5s, 0 console, 0 tràn). `test_solguard_pitch` layout/HTTP/market **OK**; `test_rendered_gallery` đỏ vì `source_sha256[index.html]` còn `f183a9989375` trong khi file đang bị Codex-1 đổi (`83e8ee34…` rồi `ac0c1eef…`).
- `evidence/public-routes.json` (03:25Z) vẫn là mốc deploy `9cefa4e`: 4 route `matches_local: true`, VSIX `abe9888f73ff` / 57853 byte, GPU `ready: true`. Chưa cập nhật file này vì `/pitch` live chưa phải deck mới. `tests/test_readme_links.py` yêu cầu `matches_local: true`.

## Canonical Patterns & Do-Not-Copy Legacy

- Lệnh 3 phút trên slide 7 là Python 3.11+ stdlib. `bash verify.sh` (venv, Playwright, Chromium, Node, Cargo) là cổng đủ, không phải nút Copy. Khóa bằng `tests/test_pitch.py`.
- Cột benchmark công khai dùng đúng cụm `111-File Corpus Noise`. Tổng 92 ca và median nằm cùng đoạn đọc kết quả, không thay thế cột noise.
- F1 92 ca là **0.9882**, không lấy `results.json` `overall.f1` (1.0). SOL-003 Quick Fix dùng `ProgramError::ArithmeticOverflow`.
- Không ghi RFC 1918 trong `demo_submission/`. Dùng RFC 5737 hoặc `127.0.0.1`.
- Không dùng một PNG cho hai trạng thái. Alias `pitch-slide-*` / `screenshots/pitch-*` phải cùng byte với `evidence/pitch-{tên}-*.png`.
- `JUDGE_EXIT:1` trong khoảng một giây là silent-auth `agy -p` khi thiếu `SSH_CONNECTION`.

## Known Limits

1. **#B4 slide 7 đã khóa trên repo.** Host `https://solguard.dtmino.com/pitch` vẫn deck cũ + beacon. Cần Zone 2 deploy `fe3d1de0` rồi chụp lại. Đừng ghi `matches_local: true` trước khi byte khớp.
2. **#B5 một nửa.** Slide 3 đã có `111-File Corpus Noise` và số 92-Case Total / Median/Case. Tab 3 (`index.html`) là việc Codex-1.
3. **`bash verify.sh` chưa xanh ở cây này.** `evidence/verify-clean.txt` và `source_sha256` vẫn `index.html` `f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2`. Codex-1 đang sửa `index.html`. Agy-1 chụp lại home/inspector sau khi UI dừng, rồi mới sửa log. Không bịa SHA.
4. Lần xanh gần nhất của cổng đầy đủ: `evidence/verify-clean.txt` 2027-01-02T02:52:32Z, tree `6b93175a`, Chrome `159.0.8154.112`, Cargo 23.70s, **208 đạt / 3 bỏ qua**, F1 `1.0 / 0.9882 / 0.963`. Corpus riêng `SKIP` khi vắng.

## Exact Test Commands

```bash
python3 -m unittest tests.test_pitch tests.test_deck test_solguard_layout_contract -v
# 2027-01-02T04:27Z: tests.test_deck 5 OK, layout 3 OK. test_pitch 2 OK sau khi parse đúng .cmd-strip.

python3 -m unittest test_ui_playwright.TestSolGuardPlaywrightUI.test_pitch_deck_desktop_and_mobile_zero_errors_and_three_criteria test_ui_playwright.TestSolGuardPlaywrightUI.test_inspector_desktop_and_mobile_pitch_nav_and_zero_overflow -v
# 2027-01-02T04:29Z: Ran 2 tests in 11.453s, OK

python3 -m unittest tests.test_evidence_hygiene test_solguard_pitch.TestPitch.test_rendered_gallery -v
# 2027-01-02T04:28Z: FAIL source_sha256 index.html (Codex-1). Pitch SHA trong viewport-report khớp file. Chưa chạy lại full bash verify.sh.
```

## Next

Zone 2 deploy deck `fe3d1de0` lên `/pitch`. Agy-1, sau khi `index.html` ngừng đổi, chụp home/inspector và ghi `source_sha256` + `evidence/verify-clean.txt`. Codex-1 thêm cột `111-File Corpus Noise` vào Tab 3. Rồi `bash verify.sh` phải `rc=0`.

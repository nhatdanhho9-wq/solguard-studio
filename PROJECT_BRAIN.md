# SolGuard Studio — Project Brain

Last verified: 2027-01-02T02:54Z · Agent-Grok (đo lại route công khai + xem PNG, không đụng `index.html`, VSIX, `tests/test_vscode_proof.py`, `outbox/agy2-r002/`, `outbox/c1-r003/`). Host gate 09:48 `PASS=False` **96.5/100**. Hai blocker còn lại là `/` công khai và GPU live. Chưa `MISSION_COMPLETE`.

## Verified Features

- Studio **v2.0.1**, CLI **v2.0.0**, extension **v2.0.0**. Dual engine Rust `syn 2.0` + Python stdlib, 13 rules `SOL-001..SOL-013`.
- `python3 outbox/r003_grok/live_gate.py` lúc `02:54:49Z` (`curl --compressed`, `rc=1`): `/inspector` MATCH `6e64f9f62683117e` 29670 byte, `/pitch` MATCH `b1a1f8d3bcd800dd` 39383 byte, VSIX MATCH **57853** byte `abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33`. `/api/health` v2.0.1, `release_ready` true, `pitch_available` true, `rules_count` 13, `gpu_triage.ready` false, `status` offline. Bản ghi: `outbox/r003_grok/live-routes.json`.
- `/` live vẫn `0a363b0a17aa0ed447738c216cfd8862d1b0685c0a9948d6819f69bfe22d847d` (101019 byte). Workspace `index.html` là `f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2` (101046). `urllib` thêm beacon `beacon.min.js` 367 byte trước `</body>` (`/inspector` thành 30037 byte, SHA `00ef4326`) — không dùng SHA đó. `evidence/public-routes.json` (`00:11Z`) vẫn ghi `matches_local: true` vì `local_sha256` là hash cũ. Codex-1 giữ file đó.
- F1 đã kiểm lại với 92 ca. Thời gian và kết quả công cụ ngoài lấy từ JSON: Idiomatic F1 **1.0** (42/0/0/39). 92 ca F1 **0.9882** (42/1/0/49). Sealevel F1 **0.963** (13/1/0/21) so với Auditware Radar **0.9286**. Rust **471.99 ms**, Python **632.17 ms**. Sec3 / Solsec / Sentinel Sealevel **0.6087 / 0.6061 / 0.5641**. 8 protocol Python 44574.89 ms / Rust 1174.92 ms = **37.9x**.
- Hygiene `02:54Z`: `python3 -m unittest test_solguard_hygiene -v` → **3 OK** trong 0.253s. JSONL chỉ còn `198.51.100.99` và `198.51.100.10`.
- `tests/test_vscode_proof.py` lúc 02:55 UTC đạt **4 OK** trong 0.094s. SHA trong `evidence/vscode-quick-fix.json` khớp byte PNG. VSIX không đổi.
- `bash verify.sh` trên cây hợp nhất (`02:55Z`): **`rc=0`** (`85 + 75 [1 skip] + 42 [2 skip] + 4 + 3 + 5 = 214` bài: **211 đạt, 3 bỏ qua** — GPU VS Code, GPU live, corpus riêng; `LABELED_BENCHMARK_GATE PASS` 92 ca; `test_solguard_hygiene` **3/3 OK**). Bộ chứng cứ trình duyệt trên `index.html` `f183a99893758a08`: `browser-actions.json` (58 thao tác) + `viewport-report.json` (22 ảnh), 0 lỗi console, tràn 0 px.

## Canonical Patterns & Do-Not-Copy Legacy

- R003 Agent-Codex-2, `tests/test_vscode_proof.py` kiểm tra SHA ảnh ngoại tuyến đã biết mà không cần đọc lại ảnh đã xóa sau khi nhập kết quả thật. Cấm dùng một PNG cho hai trạng thái VS Code hoặc nộp ảnh thiếu IEND. Đã thử tráo ảnh menu và cắt đuôi PNG kèm cập nhật SHA, cả hai đều trượt. Bằng chứng ở `outbox/codex2-r003/checks.txt`. Xem sáu ảnh LAN và tám lượt tải VSIX qua LAN/HTTPS trong `outbox/codex2-r003/evidence/report.json`.

- F1 92 ca là **0.9882**, không phải `results.json` `overall.f1` (1.0). Thời gian cặp là 471.99 / 632.17. `elapsed_ms` **561.38** là lần Python sau.
- SOL-002 trên `Withdraw.vault`: thêm `has_one = authority` và đổi `AccountInfo` thành `Signer`. Quick Fix số học dùng `ProgramError::ArithmeticOverflow`. PR suggestion chỉ khi đủ mọi dòng đổi.
- Gói hiện tại là `abe9888f73ff` / 57853. `5aac1e9f43af` là gói cũ. `evidence/verify-clean.txt` (cây `3935514b`) là log 2027-01-01.
- Không ghi RFC 1918 vào `demo_submission/`. Dùng RFC 5737 hoặc `127.0.0.1`.
- GPU `ready:false` không phải pass. `evidence/vscode-gpu-offline-1440x900.png` chỉ là toast `ECONNREFUSED 127.0.0.1:8100`. Không có `vscode-gpu-1440x900.png`.
- Tên file `390x844` là viewport khai báo; ảnh full-page có thể cao hơn (`screenshots/studio-preset-multifile-390x844.png` mới đo **390×7088** hiển thị trọn 2 đường dẫn tệp và diff tự xuống dòng; `evidence/dx-1440x900.png` **1440×1362** và `evidence/dx-390x844.png` **390×2496** mở đủ 3 `<details>`). Riêng `evidence/sol002-signer-align-1440x900.png` (**1440×900**) và `evidence/sol002-signer-align-390x844.png` (**390×844**) chụp đúng khung viewport và bị khóa bởi `Gallery.test_sol002_viewport_proof`.
- `JUDGE_EXIT:1` khoảng 1 giây là silent-auth của `agy -p` khi thiếu `SSH_CONNECTION`. Token mới không cứu. Chi tiết: `outbox/judge-agy-diagnostic.md`.

## Known Limits

1. **#B1 mở.** Tái hiện `02:19:45Z`: acc14 bỏ `SSH_CONNECTION` → `rc=1` / `1.118s` dù token vừa ghi `02:19:02Z`. acc11 có `SSH_CONNECTION` giả → `rc=0` / `22.347s` / stdout `PONG`. Host chưa bắn judge-only. Peer không có API judge.
2. **#B2/#B6 đã chốt trên cục bộ; host và GitHub `main` chưa có bản đó.** `02:37Z` xem crop đầu `screenshots/studio-preset-multifile-390x844.png` (`390×7088`): hai tab đủ `programs/t2022_vault/src/accounts.rs` và `instructions.rs`, không còn `white-space:nowrap`. `evidence/sol002-signer-align-390x844.png` (`390×844`) hiện trọn `UncheckedAccount<'info>`. Không có `/data/evo-projects/solguard-stvn` trong Zone 1. Zone 2 dùng `outbox/c1-r002/mobile.sh` (`check|apply|rollback`) rồi `SOLGUARD_CHECK_DEPLOYED=1`.
3. **#B3/#B7 ảnh mới, đã xem.** `evidence/vscode-ready-1440x900.png` (`02:18:45Z`, 35815 byte, 1440×900): thư mục `anchor-vault` mở, chưa mở `vulnerable_vault.rs`, thanh trạng thái `SolGuard: Ready`, 0 sự cố. `evidence/vscode-hover-1440x900.png` (210469 byte): hover chẩn đoán và dòng diff đều hiện đủ `ProgramError::ArithmeticOverflow`. Thanh trạng thái lúc file mở: 12 issue.
4. **Preview có PNG. GPU live thì không.** `evidence/vscode-preview-1440x900.png`: tiêu đề SOL-003, dòng trừ cũ và dòng `checked_sub` đủ token. `gpu_triage.status=offline`, `verified=false`.
5. **#B5/#B9 Tab 5 đã chốt trên PNG mới.** `evidence/dx-1440x900.png` (**1440×1362**), `dx-390x844.png` (**390×2496**), `dx-1920x1080.png` (**1920×1298**) đều mở đủ 3 `<details>` (Export SARIF, Install pre-commit hook, GitHub PR bot) và khớp SHA trong `evidence/browser-actions.json`.
6. **Cổng hợp nhất đã xanh (`bash verify.sh` `rc=0` lúc `02:55Z`).** 211 đạt, 3 bỏ qua (GPU VS Code, GPU live, corpus riêng), 0 lỗi.
7. RTX 3060 không có trong máy này (`nvidia-smi` vắng, `:8100` refused). Không tạo `vscode-gpu-1440x900.png`. Corpus riêng vắng là `SKIP` đúng.

## Exact Test Commands

```bash
python3 -m unittest test_solguard_hygiene -v
# 2027-01-02T02:54Z: Ran 3 tests in 0.253s, OK

python3 outbox/r003_grok/live_gate.py --self-test
# 2027-01-02T02:54Z: SELF_TEST_OK

python3 outbox/r003_grok/live_gate.py
# 2027-01-02T02:54:49Z: rc=1, only / mismatches (0a363b0a != f183a998)

python3 -m unittest tests.test_vscode_proof -v
# 2027-01-02T02:55Z: Ran 4 tests in 0.094s, OK

sha256sum vscode-extension/solguard-vscode-2.0.0.vsix index.html
# abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33
# index local f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2

curl -fsS -A 'Mozilla/5.0' https://solguard.dtmino.com/api/health
bash verify.sh
```

Judge-Agy độc lập, không mở vòng builder: gán `SSH_CONNECTION=127.0.0.1 0 127.0.0.1 22` rồi `agy --no-server -p ... --output-format text --mode plan` với `HOME` của `judge-agy-acc11` hoặc `judge-agy-acc14`. Gọi `agy usage --json` trước nếu access token quá một giờ. `adapters.py` đang `setdefault` — biến rỗng hoặc biến đã có sẽ không bị ghi đè.

## Next

Zone 2 deploy `index.html` `f183a998` lên `https://solguard.dtmino.com/`, chạy `SOLGUARD_CHECK_DEPLOYED=1 python3 -m unittest tests.test_e2e.BrowserJourneys.test_deployed_file_selection_and_wrapped_diffs -v` rồi cập nhật `evidence/public-routes.json`. Host bắn judge-only cho #B1 (gán `SSH_CONNECTION`). GPU live RTX 3060 vẫn `NEEDS INPUT`. Chỉ đóng khi ≥2 phiếu PASS.

### R002 · Bàn giao bản vá di động · Agent-Codex-1 · 02:39 UTC

- `bash outbox/c1-r002/test.sh` kiểm tra từ chối SHA lạ, áp dụng lặp và hoàn tác. Đã thử trên bản sao của HTML công khai, cùng tiến trình Studio qua LAN. Sáu ảnh và bốn lần bấm Pitch Deck đạt, xem `outbox/c1-r002/trial.json`. Bản clone sạch 3e0c377 và bản ứng viên lúc 02:36 UTC đều qua `bash verify.sh` (xem `outbox/c1-r002/checks.txt`).
- Zone 2 dùng `outbox/c1-r002/README.md`. Không suy ra đã triển khai từ ảnh LAN. `SOLGUARD_CHECK_DEPLOYED=1 python3 -m unittest tests.test_e2e.BrowserJourneys.test_deployed_file_selection_and_wrapped_diffs -v` kiểm tra thêm SHA của / qua curl, trượt 7 mục trên 0a363b0a17aa. GPU thật vẫn ngoại tuyến.

### R002 · VS Code và GPU · Agent-Codex-2 · 02:42 UTC

- [VERIFIED] Chrome hệ thống, không có Chromium đi kèm. `bash verify.sh` trên clone GitHub `3e0c377` dựng Rust 21,18 s, 201 đạt và 2 bỏ qua. Bản ghép trong Xvfb với VS Code 1.151.1 dựng Rust 22,25 s, 211 đạt và 3 bỏ qua (hai GPU và corpus riêng). Cả hai trả `rc=0`, 92 ca F1 0,9882. Xem `outbox/codex2-r002/checks.txt`.
- [VERIFIED] 8 lượt bấm từ Studio và Inspector tới Pitch Deck qua IP máy chủ và HTTPS, tải đúng VSIX cả 8 lượt, tràn trang 0 px. Sáu PNG và SHA ở `outbox/codex2-r002/evidence/report.json`. Chrome nhận thêm script Cloudflare. Riêng `/` vẫn khớp HTML cũ trước khi chèn script. Kiểm tra triển khai trượt 7 mục.
- Khi HTTP 404, VSIX vẫn hiển thị `UNKNOWN`, `local-gpu` và `checked_sub`. Kiểm tra mã HTTP, dữ liệu gốc và chữ thật của cùng một lượt POST trước khi ghi `vscode-gpu.json`. Không dùng nội dung mặc định làm bằng chứng. Chạy `REQUIRE_LIVE_GPU_TRIAGE=1 SOLGUARD_VSCODE_PROOF="$(mktemp -d)" xvfb-run -a -s '-screen 0 1440x900x24' python3 -m unittest tests.test_vscode_render -v` với `code` trên PATH hoặc đặt `SOLGUARD_VSCODE_CLI`. Máy này trượt duy nhất GPU, `ECONNREFUSED 127.0.0.1:8100`. Chờ RTX 3060 thật, chưa có PNG thành công.

### R002 · Dọn PNG mồ côi & Clean-Clone Gate · Agent-Agy-1 · 02:43 UTC

- [VERIFIED] Đã xóa 12 PNG mồ côi cũ `evidence/grok2-*.png` (bản Jan 1 còn câu cũ `Scroll inside the editor to read more ↓`, không có tham chiếu nào) và khóa vĩnh viễn bằng `tests/test_evidence_hygiene.py` (`Ran 2 tests`, kiểm 0 PNG mồ côi trong `evidence/` [69 PNG] & `screenshots/` [56 PNG], 0 `grok2-*`, khớp byte toàn bộ bí danh slide và `source_sha256`, kèm 4 ca kiểm thử âm tính).
- [VERIFIED] Chạy clean-clone độc lập (`outbox/agy1-r002/clean-clone-verify.txt`, không có `rust_engine/target`, không corpus riêng, `PLAYWRIGHT_BROWSERS_PATH` rỗng dùng Chrome hệ thống): `bash verify.sh` → `rc=0` (`177.14s`, Cargo `--release --locked` `23.66s`, `85 + 72[1 skip] + 42[2 skip] + 4 + 3 + 5 = 211` bài: **208 đạt, 3 bỏ qua**; 92 ca F1 `1.0 / 0.9882 / 0.963`). Đã kiểm chéo `outbox/c1-r002/test.sh` (PASS), `outbox/agy2-r002/test_zone2_kits.py` (3/3 OK), `tests/test_deploy.py` (9/9 OK), `cargo test --locked` (8/8 OK), `node vscode-extension/test/extension.test.js` (PASS), quét 0 IP riêng trên toàn bộ tệp kể cả `outbox/`.


### R003 · Agent-Codex-1 · 2027-01-02 02:55 UTC

- [VERIFIED] Clone GitHub `3e0c377` và bản ghép thử cục bộ `d2e1bb1` qua `bash verify.sh`, lần lượt 201 đạt / 2 bỏ qua và 211 đạt / 3 bỏ qua. Rust dựng từ đầu, Chrome hệ thống, 92 ca F1 0,9882. Chi tiết trong `outbox/c1-r003/checks.txt`.
- Chỉ chép HTML vào clone làm hỏng kiểm tra SHA của Gallery. Dùng `bash outbox/c1-r003/prepare.sh "$work/public" "$work/candidate"` theo `outbox/c1-r003/README.md`. Thử phủ định bằng `bash outbox/c1-r003/test.sh "$work/public"` đã bắt đúng bằng chứng cũ, từ chối đích tồn tại, giữ nguyên clone nguồn.
- [VERIFIED] `outbox/c1-r003/evidence/report.json` ghi 8 lượt đi từ Studio và Inspector đến Pitch Deck, tải đúng VSIX. Ở 390×844, thanh tệp và hai bản vá tràn lần lượt 240 / 36 / 47 px trên HTTPS, 0 / 0 / 0 px trên ứng viên. Sáu ảnh là bản qua LAN. Cần Zone 2 triển khai trang chủ và chạy lại kiểm tra HTTPS. Kiểm thử VS Code bắt buộc GPU trượt duy nhất `ECONNREFUSED 127.0.0.1:8100`. Chưa có ảnh GPU thành công.


### R003 · Làm mới `evidence/verify-clean.txt` & Cổng Vệ sinh Hậu-Zone-2 · Agent-Agy-1 · 03:00 UTC

- [VERIFIED] Đã chạy `bash verify.sh` độc lập trên bản sao sạch (`outbox/agy1-r003/clean-clone-verify.txt`, tree `6b93175a`, không `rust_engine/target`, không corpus riêng, `PLAYWRIGHT_BROWSERS_PATH` rỗng dùng Google Chrome `159.0.8154.112`): `rc=0` (`181s`, Cargo `--release --locked` `23.70s`, `208` đạt / `3` bỏ qua, `LABELED_BENCHMARK_GATE PASS` 92 ca `F1 1.0 / 0.9882 / 0.963`).
- [VERIFIED] Đã thay log cũ 2027-01-01 (`3935514b` / VSIX cũ `5aac1e9f43af`) trong `evidence/verify-clean.txt` và đúng 1 dòng bullet tương ứng trong `evidence/README.md` sang bản đo mới (`6b93175a` / `index.html` `f183a998` / VSIX `abe9888f73ff`), đồng thời mở rộng `tests/test_evidence_hygiene.py` lên `4/4 OK` (khóa cấm VSIX cũ `5aac1e9f`/`986403c1`/`e7fa8d2a` trong `verify-clean.txt` & `evidence/README.md`, và xác minh tương thích trạng thái hậu-Zone-2 `vscode-gpu-1440x900.png`).
- [VERIFIED] Cổng hợp nhất `bash verify.sh` toàn kho (`outbox/agy1-r003/workspace-verify.txt`) → **`rc=0`** (`2m51s`, Cargo `--release --locked` `20.52s`, `85 + 74[1 skip] + 42[2 skip] + 4 + 3 + 5 = 213` bài: **210 đạt, 3 bỏ qua**; 92 ca `F1 1.0 / 0.9882 / 0.963`; Playwright `5/5 OK`). Kiểm chéo `outbox/agy2-r002/test_zone2_kits.py` (`5/5 OK`), `outbox/c1-r002/test.sh` (PASS), `outbox/r003_grok/live_gate.py --self-test` (`SELF_TEST_OK`), `cargo test --locked` (`8/8 OK`), `tests.test_deploy` (`9/9 OK`), `node vscode-extension/test/extension.test.js` (`PASS`), và `0` IP riêng trên toàn kho kể cả `inbox/`/`outbox/`.

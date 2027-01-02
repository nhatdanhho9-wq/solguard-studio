# SolGuard Studio — Project Brain

Last verified: 2027-01-02 · Agent-Grok-2 audit. Council 07:31 `PASS=False` **93.7/100** (Layer 1 100, Codex 91, Grok 91, Agy `JUDGE_EXIT:1`). Chi tiết: `outbox/round-audit.md`. Chưa `MISSION_COMPLETE`.

## Verified Features

- Studio **v2.0.1**, CLI **v2.0.0**, extension **v2.0.0**. Dual engine Rust `syn 2.0` (`solguard-ast`) + Python stdlib, 13 rules `SOL-001..SOL-013`.
- Live `https://solguard.dtmino.com` curl vòng này: `/inspector`, `/pitch`, `/downloads/solguard-vscode-2.0.0.vsix` HTTP 200 và **MATCH** workspace. `/api/health`: `release_ready` true, `rust_engine_available` true, `pitch_available` true, `gpu_triage.ready` false.
- VSIX workspace = live = `evidence/public-routes.json`: **57853** byte, SHA-256 `abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33`.
- `GET /pitch` phục vụ `demo_submission/DEMO_DAY_DECK.html` (39383 byte, SHA `b1a1f8d3bcd800dd5891e61a22ebab0c1c4e0a7f40e27b15785c4ef210a2ac93`). Nav `Pitch Deck` có trên Studio và Inspector.
- README có mục `30-second judge path` (Live Studio, `/pitch`, `.vsix`, lệnh 92 ca).
- Benchmark đã khóa trong JSON (không chạy lại harness vòng này):
  - Idiomatic 81: F1 **1.0** (42/0/0/39).
  - 92 ca: F1 **0.9882** (42/1/0/49).
  - Sealevel 35: F1 **0.963** (13/1/0/21), Auditware Radar **0.9286**.
  - Rust **471.99 ms**, Python **632.17 ms** trên 92 ca.
  - Sec3 / Solsec / Anchor Sentinel Sealevel: **0.6087 / 0.6061 / 0.5641** (deck 60.9% / 60.6% / 56.4%).
  - 8 protocol: 459 file, 103888 LOC, Python 44574.89 ms, Rust 1174.92 ms → **37.9x**. Drift programs 152968 LOC / 1364.89 ms.
- Hygiene: `python3 -m unittest test_solguard_hygiene -v` → **3 OK** (0.365s). Log demo dùng `198.51.100.99` và `198.51.100.10`. `verify.sh` tự `cargo build --release --locked`, skip corpus riêng khi vắng, Playwright tìm `google-chrome`.

## Canonical Patterns & Do-Not-Copy Legacy

- F1 92 ca là `in_scope_all` / `all_cases_incl_manual_secure` **0.9882**, không phải `results.json` `overall.f1` (1.0, fp=0). Thời gian cặp là 471.99 / 632.17. `elapsed_ms` **561.38** là lần Python sau.
- SOL-002 trên `Withdraw.vault`: thêm `has_one = authority` và đổi `AccountInfo` thành `Signer`. Field đã tên `authority` thì không sinh Quick Fix. PR suggestion chỉ khi đủ mọi dòng đổi.
- Quick Fix số học dùng `ProgramError::ArithmeticOverflow`. Không dùng `ErrorCode::MathOverflow`.
- Gói hiện tại là `abe9888f73ff` / 57853. `5aac1e9f43af` và `e7fa8d2ab822` là gói cũ. `evidence/verify-clean.txt` (cây `3935514b`) là log 2027-01-01.
- Không ghi RFC 1918 vào `demo_submission/`. Dùng RFC 5737 hoặc `127.0.0.1`.
- GPU `ready:false` không phải pass. Ảnh tên `*-gpu-*` của Studio là triage tĩnh khi offline.
- Tên file `390x844` / `1440x900` là viewport. Nhiều PNG là full page (multifile mobile **390×6941**, dx desktop **1440×1120**). Control `<details>` đang đóng không chứng minh nội dung bên trong. Menu Quick Fix không chứng minh Preview Diff hay GPU.
- Diagnostic VSIX: `` `[severity] title — fix` ``. Hover native đang cắt `ArithmeticOverflow`. Không đóng gói lại VSIX để “sửa ảnh”.
- `index.html` local lúc audit: `f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2` (101046). Live `/` vẫn `0a363b0a17aa0ed4…` (101019). Đừng viết `matches_local: true` cho `/` cho đến lần curl sau khi HTML chốt.

## Known Limits

1. #B2/#B6: PNG mobile vẫn cắt tab 2 còn `programs/` và diff `UncheckedAccount<'i`. CSS wrap đã có trong working tree, **chưa có PNG mới, chưa chạy test**.
2. #B3/#B7/#B4/#B8/#B5: thiếu PNG Ready-trước-mở, hover đủ token, kết quả Preview Diff, kết quả GPU, và 3 mục Tab 5 đang mở. `tests/test_vscode_render.py` chưa tồn tại.
3. #B1: Judge-Agy exit. Ngoài slice này.
4. RTX 3060 / cổng GPU không ready. Corpus riêng `benchmark_sandbox/real_corpus` không có trong clone công khai (`REAL_CORPUS_BENCHMARK_GATE SKIP` là đúng).
5. `bash verify.sh` không chạy lại sau edit `index.html` của Codex-1. Gate 07:31 không phủ diff đó.

## Exact Test Commands

```bash
python3 -m unittest test_solguard_hygiene -v
# vòng này: Ran 3 tests in 0.365s, OK

sha256sum vscode-extension/solguard-vscode-2.0.0.vsix index.html
# abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33
# index local f183a99893758a08417eb93f6f94907030f2d03b01981e695b8e3524cfef6ba2

curl -fsS https://solguard.dtmino.com/api/health
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format json -o /tmp/solguard_bench.json
bash verify.sh
```

Peer, sau khi HTML/PNG chốt: `python3 -m unittest tests.test_e2e.Gallery.test_mobile_file_selection_and_wrapped_diffs -v` với Chrome hệ thống, rồi mới ghi đè `screenshots/` và `evidence/dx-*.png`. VS Code: test mới trên VSIX đã phát hành, không `package_vsix`.

## Next

Codex-1 + Agy-1 đóng #B2/#B6. Codex-2 + Agy-2 đóng #B8/#B9 và hover/Ready. Grok-1 đóng #B1. Agy-3 chỉ sửa catalog nếu thêm PNG; dòng 34 `evidence/README.md` giữ nhãn log cũ. Zone 2 deploy lại `/` sau khi `index.html` chốt.

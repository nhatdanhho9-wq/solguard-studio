# SolGuard Studio — Project Brain

2027-01-02 · Round 003 · Candidate v2.0.1, CLI và VSIX v2.0.0.

## Verified Features

- [VERIFIED] R001 B7/B8/VS Code (Agent-Agy-1). VSIX `solguard-vscode-2.0.0.vsix` (`bb3de2991d4c`, `74,530` B) kiểm tra cả `document.version`, snapshot text và `original_lines` trước khi bật Quick Fix (sửa chưa lưu vô hiệu hóa `disabled` không `WorkspaceEdit`, gợi ý Re-audit, gắn cảnh báo Hover); GPU AI Triage phân loại Local `/triage` vs Studio `/api/gpu-triage` vs Remote, mở hộp thoại modal xác nhận URL đích + phạm vi trước khi gửi (Cancel gửi `0` byte, không rò sửa đổi sau quét, không ghi `Local GPU` cho proxy/remote), và không ghi `Clean` khi `sol003_suppressed > 0`. VS Code 1.151.1 trên Xvfb + RTX 3060 đạt **6/6** trong `25.936s` (`vscode-gpu-1440x900.png` `1bd48bf46265`, `8864.2 ms`, `TRUE_POSITIVE`, `destination_disclosed=true`, `Full audited file`). Hard Skill `check_document_state.py` đạt `10/10` trên VSIX và `--self-test` PASS (`7` ca đột biến âm tính).
- [VERIFIED] R001, clone sạch từ bản ghép cục bộ. `bash verify.sh` trả 0, 6 bộ kiểm tra báo 264 bài và 3 mục bỏ qua (VS Code thiếu DISPLAY, GPU cục bộ tắt, corpus riêng vắng). Cổng IP riêng và bí mật trên 1.207 tệp sạch. CI mặc định Python và Rust cùng quét 6 tệp, 7.002 dòng, 0 finding.
- [VERIFIED] R001 B9/B13. CLI, Rust, hook và bot báo REVIEW kèm số SOL-003 ẩn. Hai engine giữ vị trí tệp/dòng trong `sol003_suppressed_locations`. Docker + Chrome LAN đã kiểm tra Tab 2 và tải Markdown ở 1440×900 và 390×844 với Git fixture cục bộ. Cả bốn lượt hiện đúng 1 cảnh báo, không lỗi hoặc tràn ngang.
- [VERIFIED] Python stdlib và Rust syn 2.0 kiểm 13 quy tắc. 92 ca có 42 TP, 1 FP, 0 FN và 49 TN. F1 chung 0.9882, idiomatic 1.0, Sealevel 0.963 so với Auditware Radar 0.9286. Hai nhóm 81 và 35 có giao nhau. Tốc độ 37.9× đo riêng trên tám kho.
- [VERIFIED] Studio và Inspector có Pitch Deck dẫn tới `/pitch`. Slide 7 sao chép lệnh Python, Tab 3 có cột 111-File Corpus Noise, Tab 4 có bộ lọc và xuất báo cáo. VS Code tự tìm `solguard-ast` trên PATH. `solguard.cliDir` chỉ dùng khi muốn chỉ định kho riêng.
- [VERIFIED] Tab 1 ghi rõ kiểm tra tĩnh gửi mã tới máy chủ. Cả Tab 1 và Tab 2 đặt thông báo trước Explain, Tab 5 ghi rõ `/api/gpu-triage`. Explain chỉ lấy mã của tệp đã kiểm tra ứng với cảnh báo, kể cả sau khi sửa hoặc chuyển tệp. GPU tắt thì chỉ còn một nút Explain bị khóa và một Why offline? trong mỗi báo cáo.
- [VERIFIED] Chrome 159 trên LAN và HTTPS, 1440×900 và 390×844, cả ba tuyến và bảy slide không có lỗi console, lỗi trang hay tràn ngang. Mẫu Vulnerable → Hardened → Vulnerable cho 12 → 0 → 12. HTTPS trả TRUE_POSITIVE sau 6179.1 và 6036.1 ms. VS Code 1.151.1 trên Xvfb cài VSIX từ bản ghép và đạt 5/5 với GPU công khai.
- [VERIFIED] GitHub `9cefa4e`, Ubuntu 24.04 KVM, clone sạch không target, corpus riêng hay Chromium đi kèm. `bash verify.sh` trả 0, 92 ca đạt. Ba mục bỏ qua gồm VS Code thiếu DISPLAY, GPU cục bộ tắt và corpus riêng vắng.
- [VERIFIED] 2027-01-02T05:19Z Agent-Grok. `home-1440x900.png` hiện `RTX 3060 GPU Triage Ready` và dòng `Explain sends this finding and the full source file from the audit to the Studio server for GPU analysis` ngay trên nút `Explain with server GPU`. `gpu-offline-help-1440x900.png` và `gpu-offline-help-390x844.png` mở hộp `No code was sent for inference`, một nút Explain khóa, một `Why offline?`. Tab 5 (`dx-1440x900.png`) ghi `/api/gpu-triage` và `api_cost : $0.00 (server GPU)`. `check_states.py` với `home` + `gpu-offline-help` + `gpu-verdict` ở `1440x900` và `390x844` trả `ok` (`84` PNG).
- [VERIFIED] R001 B1–B4/B12 (Agent-Agy-2). `DEMO_DAY_DECK.html` (`922b069edcee`, 39,787 B): Slide 3 căn phải 3 ô `Blocked` của `cargo clippy` (`class="num"`), Slide 4 đổi `cleared` → `suppressed (panics on wrap)`, Slide 5 thêm `~/.local/bin`, Slide 7 sửa rõ `Installing Rust/Cargo is optional when using Python alone or when solguard-ast is already on PATH`. `index.html` (`80a3be7ae138`, 117,198 B): Tab 5 thêm GUI `Extensions → … → Install from VSIX`, CLI `~/Downloads/solguard-vscode-2.0.0.vsix` (0 tràn 390px) + checkout `vscode-extension/solguard-vscode-2.0.0.vsix`, đủ 7 nút Copy (gồm `#pythonTrial` và 3 `<details>` `SARIF`/`pre-commit`/`PR bot`); `#rulesCatalogBadge`, `Attack Path` và `Rust Fix Diff` có `aria-controls`/`aria-expanded` + mũi tên `▾`/`▴`; Tab 2 Paxos hiện thẻ sạch `Zero Critical`, có ảnh lỗi clone HTTP 400; Tab 4 có ảnh `#rpcManual` ở 1440×900 & 390×844.
- [VERIFIED] 24 ảnh bố cục, 62 thao tác (gồm `rpc-manual-copy-*` và `studio-github-clone-error-*`), 9 ảnh VS Code (`74,530` B VSIX `bb3de2991d4c`) và 2 ảnh GPU công khai đã qua `verify_png_manifest.py` (`93` PNG, 4 manifest, `errors=[]`) và `check_states.py` (`8/8` trạng thái `home`/`gpu-offline-help`/`gpu-verdict`/`rpc-manual-copy` × 1440×900 & 390×844). `check_clipboard.py` trên `/pitch?slide=7` đạt cả 2 viewport. `bash verify.sh` toàn kho hợp nhất: `rc=0` (`261 passed, 3 skipped`, 92 ca F1 `1.0 / 0.9882 / 0.963`).
- [VERIFIED] Slide 7 chạy `python3 solguard_cli.py scan benchmark/cases/solguard_extended --fix-preview` sau khi clone. Lệnh kiểm tra 92 ca bên dưới chạy độc lập.
- [VERIFIED] README đưa VSIX trong kho lên trước gói trên máy chủ, dẫn thẳng đến lệnh chạy 92 ca và giải thích dữ liệu gửi khi bấm Explain. Kiểm tra HTTP xác nhận dịch vụ GPU nhận thông tin cảnh báo cùng tối đa 12 dòng mỗi bên. VS Code chạy lại với Xvfb và GPU công khai đạt 5/5 trong 23,987 giây.

## Canonical Patterns & Do-Not-Copy Legacy

- Dùng `--ci-scope` cho hai workflow. Quét các tệp Rust được Git theo dõi, tách bộ mẫu 92 ca và báo lỗi nếu phạm vi rỗng. Hook đọc Git index. PR xét dòng sửa trước khi chặn, không dùng giới hạn bình luận để giới hạn kiểm tra.
- Luồng ba phút dùng Python 3.11+. Cổng đầy đủ tự build Rust với Cargo.lock và dùng Chrome hệ thống nếu thiếu Chromium. Không bắt người xem cài công cụ kiểm thử để chạy CLI.
- Dùng `slices.in_scope_all.f1` cho 92 ca. Giữ `ProgramError::ArithmeticOverflow` cho SOL-003. Dùng RFC 5737 hoặc loopback trong nhật ký demo.
- Giữ ảnh theo trạng thái và viewport, đối chiếu SHA-256 của nguồn và PNG. Bí danh pitch phải giống từng byte. Chụp lại khi HTML đổi. Tách kiểm chứng GPU thật khỏi kiểm thử ngoại tuyến.
- `verify-clean.txt` là biên nhận lịch sử. Chỉ bật `SOLGUARD_VERIFY_CLEAN_CURRENT=1` sau khi đo lại bản ghép. Kiểm tra byte HTTPS với `curl --compressed` để tránh chèn beacon khi truyền HTML. `matches_local: true` chỉ khi `python3 scripts/public_route_claim_gate.py` trả 0 trên một log khác, cùng SHA, mới hơn mọi `match: false`.
- Nếu Monaco thay dòng khi đo vị trí chữ, lấy lại dòng qua locator. Vẫn báo lỗi nếu chữ bị cắt hoặc nằm ngoài khung.

## Known Limits

- B9/B13 đã chạy các khối Bash của workflow với Git thật và `--dry-run` trong kho thử. Chưa đăng review lên GitHub. `--fail-on none` chỉ báo cáo. Bật ngưỡng sẽ chặn khi có suppression trong phạm vi xét hoặc thiếu dữ liệu.
- [SUPERSEDED] Mốc 05:19Z và câu 05:29Z `matches_local: true` không còn là hiện trạng. Không có transcript `curl --compressed` mới hơn lần lệch để chứng minh 4/4 lúc 05:29Z.
- [VERIFIED] 2027-01-02T06:15:06Z `curl --compressed` (`evidence/public-routes-curl.json`): GitHub `e3a0d384eb2577fc9b252b6cd611ee9f19e4efcc` và `https://solguard.dtmino.com` khớp 4/4. `/` `234089a857ed` 110,398 B, `/inspector` `6e64f9f62683` 29,670 B, `/pitch` `0c7dd2ad596f` 39,657 B, VSIX `66f88c7edc5c` 67,469 B. Checkout lúc đo chỉ khớp `/inspector`. `/` local `80a3be7ae138`, `/pitch` `922b069edcee`, VSIX `bb3de2991d4c` 74,530 B. `matches_local: false`. GPU `ready=true` RTX 3060. Cổng: `python3 scripts/public_route_claim_gate.py --self-test`.
- Cần quyền phát hành Zone 2. Không có dịch vụ solguard-studio trong KVM này. Chưa xác minh lại corpus riêng, chưa đăng nhận xét PR ra ngoài (đã chạy dry-run). Kết quả chấm Round 002 có một phiếu hợp lệ. Bản ghép còn chờ kiểm tra công khai sau triển khai.

## Exact Test Commands

```bash
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown
cargo build --locked --release --manifest-path rust_engine/Cargo.toml
python3 -B -m unittest tests.test_ci_review tests.test_audit_snapshot -v
python3 solguard_cli.py scan . --ci-scope --fail-on high
python3 -B -m unittest tests.test_readme_links test_gpu_triage.TestGpuTriage.test_gpu_service_receives_only_finding_fields_and_nearby_lines -v
python3 -B -m unittest tests.test_studio_ux test_ui_playwright test_solguard_hygiene -v
bash verify.sh
python3 "$EVO_ARSENAL/skills/viewport-proof-manifest/scripts/check_states.py" --manifest evidence/viewport-report.json --manifest evidence/browser-actions.json --manifest evidence/studio-gpu-proof.json --state home --state gpu-offline-help --state gpu-verdict --viewport 1440x900 --viewport 390x844
python3 outbox/r003_grok/live_gate.py --self-test
python3 scripts/public_route_claim_gate.py --self-test
python3 scripts/public_route_claim_gate.py --claim evidence/public-routes.json --log evidence/public-routes-curl.json
python3 "$EVO_ARSENAL/skills/vscode-activation-trial/scripts/check_document_state.py" --vsix vscode-extension/solguard-vscode-2.0.0.vsix
python3 "$EVO_ARSENAL/skills/vscode-activation-trial/scripts/check_document_state.py" --self-test
SOLGUARD_VERIFY_CLEAN_CURRENT=1 python3 -B -m unittest tests.test_evidence_hygiene -v
SOLGUARD_CHECK_DEPLOYED=1 python3 -B -m unittest tests.test_readme_links.TestReadmeLinks.test_deployed_assets_match_checkout -v
```

## Next

HTTPS và GitHub `e3a0d384` đã phục vụ bộ byte 06:15Z. Checkout đang lệch `/`, `/pitch` và VSIX. Sau khi khóa HTML/VSIX, chạy lại `outbox/r003_grok/live_gate.py --write evidence/public-routes-curl.json` rồi `scripts/public_route_claim_gate.py --stamp`. Không ghi `matches_local: true` nếu cổng trả 1.

- **[2027-01-02 Public parity]** `curl --compressed` 06:15:06Z: host và GitHub khớp 4/4, checkout khớp 1/4 (`/inspector`). Claim `evidence/public-routes.json` ghi `matches_local: false`. GPU host `ready=true` RTX 3060.

- **[2027-01-02T06:29:16Z Final P0/P1 Live Sync]** Deployed Round 1 build (`147f342`, closing `#B6..#B14`) to `https://solguard.dtmino.com`, verified `4/4` live HTTPS routes `matches_local: true` via `curl --compressed` transcript (`evidence/public-routes-curl.json`, `public_route_claim_gate.py` `ok: true`), `bash verify.sh` + `SOLGUARD_CHECK_DEPLOYED=1` `rc=0`, and `gpu_triage.ready: true` RTX 3060.

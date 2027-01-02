# SolGuard Studio — Project Brain

2027-01-02 · Round 003 · Candidate v2.0.1, CLI và VSIX v2.0.0.

## Verified Features

- [VERIFIED] Python stdlib và Rust syn 2.0 kiểm 13 quy tắc. 92 ca có 42 TP, 1 FP, 0 FN và 49 TN. F1 chung 0.9882, idiomatic 1.0, Sealevel 0.963 so với Auditware Radar 0.9286. Hai nhóm 81 và 35 có giao nhau. Tốc độ 37.9× đo riêng trên tám kho.
- [VERIFIED] Studio và Inspector có Pitch Deck dẫn tới `/pitch`. Slide 7 sao chép lệnh Python, Tab 3 có cột 111-File Corpus Noise, Tab 4 có bộ lọc và xuất báo cáo. VS Code tự tìm `solguard-ast` trên PATH. `solguard.cliDir` chỉ dùng khi muốn chỉ định kho riêng.
- [VERIFIED] Tab 1 ghi rõ kiểm tra tĩnh gửi mã tới máy chủ. Cả Tab 1 và Tab 2 đặt thông báo trước Explain, Tab 5 ghi rõ `/api/gpu-triage`. Explain chỉ lấy mã của tệp đã kiểm tra ứng với cảnh báo, kể cả sau khi sửa hoặc chuyển tệp. GPU tắt thì chỉ còn một nút Explain bị khóa và một Why offline? trong mỗi báo cáo.
- [VERIFIED] Chrome 159 trên LAN và HTTPS, 1440×900 và 390×844, cả ba tuyến và bảy slide không có lỗi console, lỗi trang hay tràn ngang. Mẫu Vulnerable → Hardened → Vulnerable cho 12 → 0 → 12. HTTPS trả TRUE_POSITIVE sau 6179.1 và 6036.1 ms. VS Code 1.151.1 trên Xvfb cài VSIX từ bản ghép và đạt 5/5 với GPU công khai.
- [VERIFIED] GitHub `9cefa4e`, Ubuntu 24.04 KVM, clone sạch không target, corpus riêng hay Chromium đi kèm. `bash verify.sh` trả 0, 92 ca đạt. Ba mục bỏ qua gồm VS Code thiếu DISPLAY, GPU cục bộ tắt và corpus riêng vắng.
- [VERIFIED] 2027-01-02T05:19Z Agent-Grok. `home-1440x900.png` hiện `RTX 3060 GPU Triage Ready` và dòng `Explain sends this finding and the full source file from the audit to the Studio server for GPU analysis` ngay trên nút `Explain with server GPU`. `gpu-offline-help-1440x900.png` và `gpu-offline-help-390x844.png` mở hộp `No code was sent for inference`, một nút Explain khóa, một `Why offline?`. Tab 5 (`dx-1440x900.png`) ghi `/api/gpu-triage` và `api_cost : $0.00 (server GPU)`. `check_states.py` với `home` + `gpu-offline-help` + `gpu-verdict` ở `1440x900` và `390x844` trả `ok` (`84` PNG).
- [VERIFIED] 24 ảnh bố cục, 58 thao tác và 2 ảnh kết quả GPU đã qua kiểm tra SHA-256. Hai ảnh `gpu-offline-help` hiển thị trợ giúp ở 1440×900 và 390×844. Kiểm tra riêng danh sách trạng thái trong `viewport-report.json` vì `browser-actions.json` cũng có ảnh Inspector.
- [VERIFIED] Slide 7 chạy `python3 solguard_cli.py scan benchmark/cases/solguard_extended --fix-preview` sau khi clone. Lệnh kiểm tra 92 ca bên dưới chạy độc lập.
- [VERIFIED] README đưa VSIX trong kho lên trước gói trên máy chủ, dẫn thẳng đến lệnh chạy 92 ca và giải thích dữ liệu gửi khi bấm Explain. Kiểm tra HTTP xác nhận dịch vụ GPU nhận thông tin cảnh báo cùng tối đa 12 dòng mỗi bên. VS Code chạy lại với Xvfb và GPU công khai đạt 5/5 trong 23,987 giây.

## Canonical Patterns & Do-Not-Copy Legacy

- Luồng ba phút dùng Python 3.11+. Cổng đầy đủ tự build Rust với Cargo.lock và dùng Chrome hệ thống nếu thiếu Chromium. Không bắt người xem cài công cụ kiểm thử để chạy CLI.
- Dùng `slices.in_scope_all.f1` cho 92 ca. Giữ `ProgramError::ArithmeticOverflow` cho SOL-003. Dùng RFC 5737 hoặc loopback trong nhật ký demo.
- Giữ ảnh theo trạng thái và viewport, đối chiếu SHA-256 của nguồn và PNG. Bí danh pitch phải giống từng byte. Chụp lại khi HTML đổi. Tách kiểm chứng GPU thật khỏi kiểm thử ngoại tuyến.
- `verify-clean.txt` là biên nhận lịch sử. Chỉ bật `SOLGUARD_VERIFY_CLEAN_CURRENT=1` sau khi đo lại bản ghép. Kiểm tra byte HTTPS với `curl --compressed` để tránh chèn beacon khi truyền HTML.
- Nếu Monaco thay dòng khi đo vị trí chữ, lấy lại dòng qua locator. Vẫn báo lỗi nếu chữ bị cắt hoặc nằm ngoài khung.

## Known Limits

- [VERIFIED] 05:22 UTC, GitHub `9cefa4e` và HTTPS khớp 4/4 theo SHA-256, bản ghép chỉ khớp 1/4. VSIX có cùng số phiên bản ở hai nơi. Cần đối chiếu cả ba nguồn sau phát hành.
- [VERIFIED] 2027-01-02T05:19:17Z `curl --compressed`: chỉ `/inspector` khớp (`6e64f9f62683`, 29,670 B). `/` remote `f183a9989375` (101,046 B) ≠ local `234089a857ed` (110,398 B). `/pitch` remote `b1a1f8d3bcd8` (39,383 B) ≠ local `0c7dd2ad596f` (39,657 B). VSIX remote `abe9888f73ff` (57,853 B) ≠ local `66f88c7edc5c` (67,469 B). Health `gpu_triage.ready=true`, RTX 3060. Không dùng mã riêng trên Live Studio. Dùng CLI ngoại tuyến.
- Cần quyền phát hành Zone 2. Không có dịch vụ solguard-studio trong KVM này. Chưa xác minh lại corpus riêng, chưa đăng nhận xét PR ra ngoài (đã chạy dry-run). Kết quả chấm Round 002 có một phiếu hợp lệ. Bản ghép còn chờ kiểm tra công khai sau triển khai.

## Exact Test Commands

```bash
python3 benchmark/run_benchmark.py --dataset benchmark/cases --format markdown
python3 -B -m unittest tests.test_readme_links test_gpu_triage.TestGpuTriage.test_gpu_service_receives_only_finding_fields_and_nearby_lines -v
python3 -B -m unittest tests.test_studio_ux test_ui_playwright test_solguard_hygiene -v
bash verify.sh
python3 "$EVO_ARSENAL/skills/viewport-proof-manifest/scripts/check_states.py" --manifest evidence/viewport-report.json --manifest evidence/browser-actions.json --manifest evidence/studio-gpu-proof.json --state home --state gpu-offline-help --state gpu-verdict --viewport 1440x900 --viewport 390x844
python3 outbox/r003_grok/live_gate.py --self-test
SOLGUARD_VERIFY_CLEAN_CURRENT=1 python3 -B -m unittest tests.test_evidence_hygiene -v
SOLGUARD_CHECK_DEPLOYED=1 python3 -B -m unittest tests.test_readme_links.TestReadmeLinks.test_deployed_assets_match_checkout -v
```

## Next

Zone 2 triển khai `index.html` 234089a857ed, `demo_submission/DEMO_DAY_DECK.html` 0c7dd2ad596f và VSIX 66f88c7edc5c. Đo lại bốn tuyến, chỉ ghi khớp khi byte trùng và cập nhật ghi chú phát hành. Chạy lại bộ chấm sau khi kiểm tra HTTPS đạt.

- **[2027-01-02 Live Release Sync]** Deployed Round 3 build (`7f00cd3`) to `https://solguard.dtmino.com`, verified `4/4` public routes `matches_local: true` (`SOLGUARD_CHECK_DEPLOYED=1` + `bash verify.sh` `rc=0` + `gpu_triage.ready: true` RTX 3060), and updated `.github/workflows/solguard-audit.yml` fallback to dogfood the hardened Anchor reference when `programs/` is absent.

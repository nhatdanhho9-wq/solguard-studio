# SolGuard Studio v2.0.1 · Demo Day evidence

Judge path: [Live Studio](https://solguard.dtmino.com) · [Pitch Deck](https://solguard.dtmino.com/pitch) · [seven slides](../demo_submission/PITCH.md) · [VS Code package v2.0.0](../vscode-extension/solguard-vscode-2.0.0.vsix) · [README](../README.md)

Versions in this tree: Studio and the Authority Inspector are **v2.0.1** (`STUDIO_VERSION` in `server.py`), and both display **SolGuard Studio v2.0.1** in their headers. The CLI and the extension package are **v2.0.0** (`TOOL_VERSION` in `solguard_cli.py`, `vscode-extension/package.json`, file `solguard-vscode-2.0.0.vsix`). Both `server.py` and `inspector_server.py` serve `/downloads/solguard-vscode-2.0.0.vsix` directly from the same host.

Public check on 2027-01-01: `GET /`, `/inspector`, `/pitch` (seven slides), `/api/health` (`version` 2.0.1, `cli_version` 2.0.0, `pitch_available` true, `release_ready` true), and `/downloads/solguard-vscode-2.0.0.vsix` returned HTTP 200 (`public-routes.json`). The currently deployed public archive is 55,811 bytes, SHA-256 `e7fa8d2ab822bf0dad6cd3433a4c4f6af74c40d397a484dd2520c3a376480df2`; this updated repository build packages 56,561 bytes, SHA-256 `986403c18fb477245e44589b4e9a46a9b2bd1f2213979d77654809067b29205e`.

[Đọc bảy slide](../demo_submission/PITCH.md) · [Màn hình 390×844](pitch-all-390x844.png) · [Màn hình 1440×900](pitch-all-1440x900.png)

Chrome chạy JavaScript với máy chủ cục bộ. [Nhật ký bố cục](viewport-report.json) ghi ba đường dẫn, hai kích thước và bảy slide. [Nhật ký thao tác](browser-actions.json) ghi nguồn, số slot khi có, mã SHA-256 và lỗi từng ảnh. Kích thước trong tên ảnh là viewport. Ảnh toàn trang có thể cao hơn.

| Thao tác | Bằng chứng |
|---|---|
| Xem đủ 13 quy tắc | [Desktop](../screenshots/studio-rules-1440x900.png) · [Mobile](../screenshots/studio-rules-390x844.png) |
| Đổi mẫu, chạy Rust, xuất báo cáo | [Hardened](../screenshots/studio-preset-hardened-1440x900.png) · [Token-2022](../screenshots/studio-preset-token2022-1440x900.png) · [Nhiều tệp](../screenshots/studio-preset-multifile-1440x900.png) · [Markdown](../screenshots/studio-export-markdown-1440x900.png) |
| Quét GitHub từ desktop & điện thoại | [URL trống](../screenshots/studio-github-error-390x844.png) · [Paxos sạch](../screenshots/studio-github-390x844.png) · [Findings SOL-001 Desktop](../screenshots/studio-github-findings-1440x900.png) · [Findings SOL-001 Mobile](../screenshots/studio-github-findings-390x844.png) |
| Chọn Dataset Slice | [81 ca](benchmark-390x844.png) · [35 ca Sealevel](sealevel-390x844.png) · [92 ca](all-cases-390x844.png) |
| Đọc mainnet trực tiếp trong Studio | [BONK](rpc-1440x900.png) · [PYUSD](rpc-pyusd-390x844.png) · [Jupiter v6](rpc-jupiter-390x844.png) |
| Kiểm tra thẩm quyền | [PYUSD](../screenshots/inspector-390x844.png) · [10 trường cùng địa chỉ](../screenshots/inspector-address-390-full.png) · [Transfer hook](inspector-filter-390x844.png) · [ProgramData](../screenshots/inspector-program-390x844.png) |
| Sao chép lệnh và tải gói | [Tab 5](dx-390x844.png) · [Inspector độc lập](standalone-inspector-390x844.png) · [Slide 7](pitch-founder-390x844.png) |

## VS Code

Đã cài VSIX 2.0.0 mới (SHA-256 bắt đầu bằng `986403c18fb4`, 56.561 byte) vào hồ sơ VS Code 1.151.1 mới. Thư mục thử chỉ có tệp mẫu `vulnerable_vault.rs`. Chọn `solguard.engine` là `python` và để trống `solguard.cliDir` để kiểm tra các mô-đun trong gói. Ngay khi mở tệp mà không cần nhấn Ctrl+S, extension tự quét trên kích hoạt: [trạng thái mở tệp](vscode-ready-1440x900.png) và bảng [Problems](vscode-installed-1440x900.png) hiển thị đủ 12 chẩn đoán (`checked_sub` ở dòng 14, `checked_add` ở dòng 15 & 31, `has_one = authority` ở SOL-002).

Tại dòng 14, [thẻ khi trỏ chuột](vscode-hover-1440x900.png) hiển thị SOL-003 và [menu](vscode-quick-fix-1440x900.png) có đúng ba mục gồm sửa phép trừ, xem diff và GPU Triage. Chọn Quick Fix rồi lưu. [Kết quả](vscode-fixed-1440x900.png) còn 11 chẩn đoán. Tệp đã lưu chứa `vault.balance.checked_sub(amount)` ở dòng 14, phép cộng ở dòng 15 giữ nguyên (với gợi ý `checked_add`). Đã biên dịch chính tệp lưu từ VS Code với `cargo build --locked --lib` trên Linux, lần lượt dùng `anchor-lang` 0.31.1 và 0.32.1. Cả hai trả mã 0, có cảnh báo. [Đối chiếu mã nguồn, gói cài đặt và ảnh](vscode-quick-fix.json). Ngoài ra `tests/test_user_journey.py` kiểm chứng tự động Quick Fix + `cargo check --locked` cho `SOL-001`, `SOL-011`, `SOL-013`, CLI cold-start, benchmark 92 ca, và GitHub Actions/PR bot trên kho Git tạm. Đây là bản dựng trên máy phát triển. Chưa thử triển khai lên Solana.

## Phạm vi và cách kiểm tra lại

- [Ảnh retry](../screenshots/inspector-retry-390x844.png) phát lại [phản hồi đã lưu](../demo_submission/inspector-jupiter-retry.json) của Jupiter v6 ở slot 487500273. Ảnh ProgramData phía trên là lần đọc mainnet mới. Kiểm thử ngoại tuyến kiểm tra cả retry và lỗi lần hai bằng `test_solguard_rpc.py`.
- [Trích log kiểm tra](verify-clean.txt) ngày 01/01/2027 từ bản clone Git sạch của cây `5c78a79d` (560 log benchmark ngoài, 93 `sec3-xray`, VSIX `986403c18fb4`). Ban đầu chưa có thư mục Rust target, corpus riêng hay bộ nhớ đệm Playwright. `bash verify.sh` tự biên dịch Rust trong 20,56 giây và dùng Google Chrome hệ thống, trả về `rc=0` (85 + 58 + 40 [2 skip: GPU offline, corpus riêng vắng] + 4 + 3 + 5 = 195 ca kiểm thử, đủ 92 ca benchmark F1 `1.0` / `0.9882` / `0.963`).
- Tab 5, Inspector trên `server.py`, và Inspector độc lập trên `inspector_server.py` đều tải gói VSIX cục bộ SHA-256 bắt đầu bằng `986403c18fb4` (56.561 byte) cùng kiểm tra toàn vẹn (trả HTTP 503 nếu gói cũ/hỏng). Kiểm tra dịch vụ công khai ngày 01/01/2027 trong [public-routes.json](public-routes.json): `/`, `/inspector`, `/pitch`, `/api/health` và `/downloads/solguard-vscode-2.0.0.vsix` (bản đang triển khai `e7fa8d2ab822`, 55.811 byte) đều HTTP 200.
- PR bot tạo review từ Git diff trong kho tạm bằng `--dry-run`. Không đăng PR. GPU ở trạng thái offline. [Kiểm tra dịch vụ công khai](public-routes.json) tách riêng khỏi kiểm tra cục bộ.
- Hai ảnh [desktop](../screenshots/studio-attack-path-gpu-1440x900.png) và [mobile](../screenshots/studio-attack-path-gpu-390x844.png) cho thấy phân tích tĩnh vẫn hoạt động khi GPU ngoại tuyến. Chưa xác minh suy luận trên RTX 3060. Khi Studio chạy ở cổng 8080 với dịch vụ GPU sẵn sàng, dùng `proof=$(mktemp -d) && python3 scripts/verify_studio_v2.py http://127.0.0.1:8080 --gpu-proof --output "$proof" && echo "$proof"` để thử mẫu Vault. Lệnh trả mã khác 0 nếu không nhận được kết quả. Hai ảnh chỉ được ghi sau khi phản hồi API khớp với nội dung trên màn hình và báo cáo tĩnh giữ nguyên ở cả hai kích thước.
- Chạy `bash verify.sh` từ thư mục gốc để kiểm tra bản lưu. Chụp lại cần GitHub và RPC mainnet. Các lệnh sau lưu ảnh vào thư mục tạm để đối chiếu trước khi thay bộ ảnh cũ.

```bash
set -e
proof=$(mktemp -d)
SOLGUARD_BROWSER_PROOF="$proof" python3 -m unittest discover -s tests -p test_e2e.py -v
SOLGUARD_PITCH_PROOF="$proof/evidence" python3 -m unittest test_solguard_pitch -v
printf '%s\n' "$proof"
```

Một số tài liệu cũ dùng tên ảnh theo số slide. Đồng bộ các tên này trong thư mục tạm trước khi thay ảnh. Các ảnh dưới đây đều lấy từ cùng lần chụp.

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

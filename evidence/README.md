# SolGuard Studio v2.0.1 · Bằng chứng Demo Day

[Đọc bảy slide](../demo_submission/PITCH.md) · [Màn hình 390×844](pitch-all-390x844.png) · [Màn hình 1440×900](pitch-all-1440x900.png)

Chrome chạy JavaScript với máy chủ cục bộ. [Nhật ký bố cục](viewport-report.json) ghi ba đường dẫn, hai kích thước và bảy slide. [Nhật ký thao tác](browser-actions.json) ghi nguồn, số slot khi có, mã SHA-256 và lỗi từng ảnh. Kích thước trong tên ảnh là viewport. Ảnh toàn trang có thể cao hơn.

| Thao tác | Bằng chứng |
|---|---|
| Xem đủ 13 quy tắc | [Desktop](../screenshots/studio-rules-1440x900.png) · [Mobile](../screenshots/studio-rules-390x844.png) |
| Đổi mẫu, chạy Rust, xuất báo cáo | [Hardened](../screenshots/studio-preset-hardened-1440x900.png) · [Token-2022](../screenshots/studio-preset-token2022-1440x900.png) · [Nhiều tệp](../screenshots/studio-preset-multifile-1440x900.png) · [Markdown](../screenshots/studio-export-markdown-1440x900.png) |
| Quét GitHub từ điện thoại | [URL trống](../screenshots/studio-github-error-390x844.png) · [Paxos, 13 tệp tại 90325c53ddb2](../screenshots/studio-github-390x844.png) |
| Chọn Dataset Slice | [81 ca](benchmark-390x844.png) · [35 ca Sealevel](sealevel-390x844.png) · [92 ca](all-cases-390x844.png) |
| Đọc mainnet trực tiếp trong Studio | [BONK](rpc-1440x900.png) · [PYUSD](rpc-pyusd-390x844.png) · [Jupiter v6](rpc-jupiter-390x844.png) |
| Kiểm tra thẩm quyền | [PYUSD](../screenshots/inspector-390x844.png) · [10 trường cùng địa chỉ](../screenshots/inspector-address-390-full.png) · [Transfer hook](inspector-filter-390x844.png) · [ProgramData](../screenshots/inspector-program-390x844.png) |
| Sao chép lệnh và tải gói | [Tab 5](dx-390x844.png) · [Inspector độc lập](standalone-inspector-390x844.png) · [Slide 7](pitch-founder-390x844.png) |

## VS Code

Đã cài VSIX 2.0.0 (SHA-256 bắt đầu bằng `e7fa8d2ab822`) vào hồ sơ VS Code 1.151.1 mới. Thư mục thử chỉ có tệp mẫu. Chọn `solguard.engine` là `python` và để trống `solguard.cliDir` để kiểm tra các mô-đun trong gói. Lúc mở lần đầu, thanh trạng thái hiện [Ready](vscode-ready-1440x900.png). Sau Ctrl+S, [Problems](vscode-installed-1440x900.png) hiển thị 12 chẩn đoán.

Tại dòng 14, [thẻ khi trỏ chuột](vscode-hover-1440x900.png) hiển thị SOL-003 và [menu](vscode-quick-fix-1440x900.png) có đúng ba mục gồm sửa phép trừ, xem diff và GPU Triage. Chọn Quick Fix rồi lưu. [Kết quả](vscode-fixed-1440x900.png) còn 11 chẩn đoán. Tệp đã lưu chứa `vault.balance.checked_sub(amount)` ở dòng 14, phép cộng ở dòng 15 giữ nguyên. Đã biên dịch chính tệp lưu từ VS Code với `cargo build --locked --lib` trên Linux, lần lượt dùng `anchor-lang` 0.31.1 và 0.32.1. Cả hai trả mã 0, có cảnh báo. [Đối chiếu mã nguồn, gói cài đặt và ảnh](vscode-quick-fix.json). Đây là bản dựng trên máy phát triển. Chưa thử triển khai lên Solana.

## Phạm vi và cách kiểm tra lại

- [Ảnh retry](../screenshots/inspector-retry-390x844.png) phát lại [phản hồi đã lưu](../demo_submission/inspector-jupiter-retry.json) của Jupiter v6 ở slot 487500273. Ảnh ProgramData phía trên là lần đọc mainnet mới. Kiểm thử ngoại tuyến kiểm tra cả retry và lỗi lần hai bằng `test_solguard_rpc.py`.
- [Trích log kiểm tra](verify-clean.txt) ngày 01/01/2027 từ bản clone Git cục bộ của cây `47e3a401`, trước khi khóa phụ thuộc kiểm thử Anchor. Ban đầu chưa có thư mục Rust target, corpus riêng hay bộ nhớ đệm Playwright. `bash verify.sh` tự biên dịch Rust và dùng Google Chrome hệ thống, trả về 0, Cargo biên dịch trong 19,60 giây. Hai ca bỏ qua cần GPU đang chạy và corpus riêng. Cả 92 ca có nhãn đã chạy.
- Tab 5 và Inspector trên máy chủ Studio tải đúng gói VSIX đã sửa. Inspector độc lập trỏ tới website công khai. [Phép đo lúc 11:57 UTC](public-routes.json) ghi nhận gói công khai cũ cùng số phiên bản nhưng khác SHA-256 và trang `/pitch` còn trả 404.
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

# SolGuard Studio v2.0.1 · Demo Day evidence

Judge path: [Live Studio](https://solguard.dtmino.com) · [Pitch Deck](https://solguard.dtmino.com/pitch) · [seven slides](../demo_submission/PITCH.md) · [VS Code package v2.0.0](../vscode-extension/solguard-vscode-2.0.0.vsix) · [README](../README.md)

Versions in this tree: Studio and the Authority Inspector are **v2.0.1** (`STUDIO_VERSION` in `server.py`), and both display **SolGuard Studio v2.0.1** in their headers. The CLI and the extension package are **v2.0.0** (`TOOL_VERSION` in `solguard_cli.py`, `vscode-extension/package.json`, file `solguard-vscode-2.0.0.vsix`). Both `server.py` and `inspector_server.py` serve `/downloads/solguard-vscode-2.0.0.vsix` directly from the same host.

Public check on 2027-01-02T03:25Z (`curl` with a Chrome user-agent): `/`, `/inspector`, `/pitch`, `/api/health` (`version` 2.0.1, `cli_version` 2.0.0, `rules_count` 13, `rust_engine_available` true, `pitch_available` true, `release_ready` true, `gpu_triage.ready` true on NVIDIA GeForce RTX 3060 / `Qwen/Qwen2.5-Coder-3B-Instruct`), and `/downloads/solguard-vscode-2.0.0.vsix` all returned HTTP 200 and matched this tree byte-for-byte (`matches_local: true` in [public-routes.json](public-routes.json)): live `/` is 101,046 bytes (SHA-256 `f183a99893758a08…`) and VSIX is 57,853 bytes (SHA-256 `abe9888f73ff920b564a23b6c08ddc9077161e25e62dda1615b2d792af22bb33`).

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

VS Code 1.151.1 ran the published VSIX 2.0.0 in a clean profile (57,853 bytes, SHA-256 prefix `abe9888f73ff`). Run `python3 -m unittest tests.test_vscode_proof -v` to check the [archive, saved edits and screenshot hashes](vscode-quick-fix.json).

[Trạng thái trước khi mở tệp](vscode-ready-1440x900.png) (1440×900, ghi `02:18:45Z`): Explorer có `Anchor.toml` và `vulnerable_vault.rs`, chưa có tab soạn thảo. Thanh trạng thái ghi `SolGuard: Ready` và 0 sự cố. Đây là ảnh Ready-idle. Ảnh [Problems sau khi mở tệp](vscode-installed-1440x900.png) vẫn là bản 2027-01-01.

[Hover dòng 14](vscode-hover-1440x900.png) (ghi `02:18:45Z`) hiện đủ cụm `ProgramError::ArithmeticOverflow` trên chẩn đoán và trên dòng diff thêm. Thanh trạng thái lúc tệp đang mở: 12 issue. [Menu Quick Fix](vscode-quick-fix-1440x900.png) vẫn là ảnh 2027-01-01 (ba mục). [Kết quả sau khi lưu](vscode-fixed-1440x900.png) còn 11 chẩn đoán theo JSON. Dòng đã lưu là `vault.balance.checked_sub(amount)` với `ProgramError::ArithmeticOverflow`. `cargo build --locked --lib` cho `anchor-lang` 0.31.1 và 0.32.1 đều `exit_code` 0. [Đối chiếu](vscode-quick-fix.json).

[Preview Unified Diff](vscode-preview-1440x900.png) (`preview_diff.status=verified`, `02:16:45Z`) hiện dòng cũ `vault.balance - amount` và dòng mới `checked_sub` đủ token. [GPU](vscode-gpu-1440x900.png) (`gpu_triage.status=verified`, `verified=true`, `2027-01-02T03:20:39Z`) chạy thật trên **NVIDIA GeForce RTX 3060** (`Qwen/Qwen2.5-Coder-3B-Instruct`, chi phí `$0.00`, độ trễ `8752.6 ms`) trả về `TRUE_POSITIVE` cho `SOL-003` và giữ nguyên 12 chẩn đoán tĩnh.

To collect a fresh verdict on Linux with VS Code on PATH and the RTX 3060 service running, use `SOLGUARD_VSCODE_PROOF="$(mktemp -d)" REQUIRE_LIVE_GPU_TRIAGE=1 xvfb-run -a -s '-screen 0 1440x900x24' python3 -m unittest tests.test_vscode_render -v`. An unavailable service fails this check. The editor keeps all 12 diagnostics.

`tests/test_user_journey.py` kiểm Quick Fix và `cargo check --locked` cho `SOL-001`, `SOL-011`, `SOL-013`. Đây là bản dựng trên máy phát triển. Chưa triển khai lên Solana.

For SOL-002, I undid the arithmetic edit before opening [Quick Fix at line 48](vscode-authority-1440x900.png). The [saved CloseVault edit](vscode-close-1440x900.png) adds a signer and binds it to the stored authority. Clients must supply that signer. The saved file built with Anchor 0.31.1 and 0.32.1 using the locked dependencies. The other findings remain for review.

## Phạm vi và cách kiểm tra lại

- [Ảnh retry](../screenshots/inspector-retry-390x844.png) phát lại [phản hồi đã lưu](../demo_submission/inspector-jupiter-retry.json) của Jupiter v6 ở slot 487500273. Ảnh ProgramData phía trên là lần đọc mainnet mới. Kiểm thử ngoại tuyến kiểm tra cả retry và lỗi lần hai bằng `test_solguard_rpc.py`.
- [Clean clone log](verify-clean.txt) from 2027-01-02 (`02:52:32Z`) for tree `6b93175a`, `index.html` `f183a998`, and VSIX `abe9888f73ff`. With no Rust target, bundled Chromium or private corpus, `bash verify.sh` built the engine (`23.70s`) and used system Chrome (`159.0.8154.112`). 208 tests passed and 3 were skipped (headless VS Code desktop without `DISPLAY`/`code`, offline GPU, and absent private corpus). The benchmark ran all 92 cases (`F1 1.0 / 0.9882 / 0.963`).
- Tab 5, Inspector trên `server.py`, và Inspector độc lập trên `inspector_server.py` đều tải gói VSIX cục bộ SHA-256 bắt đầu bằng `abe9888f73ff` (57.853 byte) cùng kiểm tra toàn vẹn (trả HTTP 503 nếu gói cũ/hỏng). Ảnh Tab 5 mới chụp trên `index.html` `f183a998` ([dx desktop](dx-1440x900.png) `1440×1362`, [dx mobile](dx-390x844.png) `390×2496`, `dx-1920x1080.png` `1920×1298`) đều mở sẵn đủ 3 mục Export SARIF, Install pre-commit hook và GitHub PR bot; `screenshots/studio-preset-multifile-390x844.png` (`390×7088`) hiển thị trọn hai đường dẫn tệp và Unified Diff tự xuống dòng không cắt chữ; `sol002-signer-align-1440x900.png` (`1440×900`) và `sol002-signer-align-390x844.png` (`390×844`) chụp đủ khung viewport và khớp SHA trong `browser-actions.json` (58 thao tác) cùng `viewport-report.json` (22 ảnh), 0 lỗi console, tràn 0 px. Live `/` đã triển khai và khớp byte-for-byte với `index.html` `f183a9989375` (`SOLGUARD_CHECK_DEPLOYED=1` PASS).
- PR bot tạo review từ Git diff trong kho tạm bằng `--dry-run`. Không đăng PR. Dịch vụ GPU RTX 3060 trên máy chủ công khai đang online (`ready: true`). [Kiểm tra dịch vụ công khai](public-routes.json) tách riêng khỏi kiểm tra cục bộ.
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

# OGK — Đồng hành cùng trẻ quản lý thời gian dùng máy

Ứng dụng cho trẻ 6–11 tuổi và phụ huynh: minh bạch, có biểu tượng luôn hiện, giải thích lý do chặn, không theo dõi lén.

**Huy**: Server/đồng bộ/bảo mật. **Dương**: lõi Agent Windows/DNS. **Tuấn**: Dashboard/Tray/kiểm thử/tài liệu.
Đọc [phân công](CHIA_VIEC.md), [quy tắc](AGENTS.md) và [hợp đồng](docs/CONTRACT.md).

## Trạng thái nhánh `main` (đã gộp đủ 3 khối A + B + C)

Toàn bộ 3 khối kiến trúc đã được hợp nhất vào `main` qua PR #1–#4:

- **Khối A — Windows Agent (`agent/`):** Windows Service `OGKAgent` (`service.py`), `timekeeper.py` (`time.monotonic()`, lịch 7×48, chống chỉnh lùi/tua giờ), `appctl.py` (tên + SHA-256 PE), `dnsproxy.py` (`127.0.0.1:53`, miễn chặn `111.gov.vn`/trường học, SafeSearch, lọc 6 nhóm `data/categories.csv`), `platform_win.py` (DPAPI User-scope, ACL, WTS lock, DNS watchdog).
- **Khối B — Server & Đồng bộ (`server/`, `common/`, `agent/sync.py`):** FastAPI + SQLAlchemy + SQLite WAL, Argon2id, JWT HttpOnly + CSRF (kể cả `/auth/logout`), RBAC, chống IDOR ở tầng DB, atomic `/enroll`, HMAC-SHA256 policy, TLS Cert Pinning (REST & WS), WebSocket `/ws/agent` qua `Authorization: Bearer` (F-12), tách quyền chỉ-đọc `/child-view/*` qua `POST /children/{id}/child-view-token` (F-13), hàng đợi sự kiện offline 7 trường + `idempotency_key`, tự xóa 90 ngày, mount `dashboard/` kèm HTTP security headers.
- **Khối C — Dashboard, Tray & Kiểm thử (`dashboard/`, `agent/tray/`, `data/`, `tests/`):** Giao diện responsive (không CDN, `Chart.js` cục bộ), đồng bộ CSRF trong bộ nhớ JS, `createChildApi` (`credentials: 'omit'`, từ chối `?token=`), Tray UI (`POST /idle`, `GET /transparency`, cảnh báo 10/5/1p + 60s ân hạn, gửi yêu cầu trẻ), công cụ đo M4 và bộ test tự động.
- **Việc đo đạc thực địa còn lại trên VM Windows sạch:** chạy và lưu biên bản [5 kịch bản tích hợp](docs/L6_INTEGRATION.md), đo `tests/check_domains.py` + M4 thật (≥ 30 mẫu/nhóm), bấm giờ cài đặt VM sạch ≤ 15 phút, tổng hợp báo cáo và quay `demo/video.mp4`.

Chạy lại kiểm thử tự động trên `main` bằng `pytest` và `node --test tests/test_*.mjs` (hoặc `python tests/run_l6.py --out docs/results/<tên-đợt>` để lưu bằng chứng mới).

## Kế hoạch chuẩn bị trong 15 phút (VM Windows sạch)

Đây là mục tiêu cần bấm giờ thực tế sau khi merge đủ 3 nhánh vào `main`, dành cho **VM thử nghiệm Windows 10/11** đã có Python 3.11 (kèm Tkinter), Node.js và bản sao repo. Tải/cài prerequisite trước buổi demo; thời gian mạng chưa được tính là đã kiểm chứng.

| Thời gian dự kiến | Thao tác |
|---|---|
| 0–3 phút | Kiểm tra tài khoản Admin / Standard User, phiên bản Python 3.11 & Node.js |
| 3–7 phút | Cài đặt vào `C:\Program Files\OGK`, khóa ACL, tạo `.venv` và cài dependencies |
| 7–11 phút | Áp dụng gia cố mạng (khóa Proxy `HKCU`, tắt DoH trình duyệt, Firewall), chạy test |
| 11–15 phút | Khởi chạy Server/Service/Tray (hoặc demo giả lập) và kiểm tra luồng ghép đôi |

Trên VM sạch (mở PowerShell với quyền **Administrator** khi cài đặt vào `C:\Program Files\OGK`):

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r tests/requirements-l6.txt
node --version
.\.venv\Scripts\python.exe tests/run_l6.py --out docs/results/l6-vm-first-run
```

Mỗi lần dùng thư mục `--out` mới (công cụ từ chối ghi đè bằng chứng cũ). `tests/requirements-l6.txt` chỉ phục vụ test/M4, không thay dependencies của `server/` và `agent/`.

## Cài đặt an toàn & Gia cố hệ thống Windows (Production / VM Lab)

Áp dụng các bước dưới đây khi triển khai thực tế trên máy của trẻ để phòng chống các lỗ hổng tầng hệ điều hành và mạng (**F-04, F-05, F-06, F-13, F-16** trong báo cáo kiểm định an ninh):

### 1. Chống leo thang đặc quyền lên `SYSTEM` (F-16 — LPE)

- **Đặt mã nguồn & môi trường Python trong `C:\Program Files\OGK`** (tuyệt đối không cài trong `C:\Users\...`, `Desktop` hay thư mục mà tài khoản trẻ có quyền ghi).
- **Khóa quyền ACL** để `Standard User` chỉ đọc/chạy mã nguồn, không thể sửa tệp `.py`/`.pyd`/DLL thực thi dưới `LocalSystem`:

```powershell
# Khóa thư mục cài đặt: chỉ SYSTEM và Administrators có toàn quyền, Users chỉ đọc/thực thi
icacls "C:\Program Files\OGK" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX"

# Khóa thư mục dữ liệu (SQLite cache, DPAPI creds): chỉ SYSTEM và Administrators
icacls "C:\ProgramData\OGK" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"
```

- **Chạy Python ở chế độ cách ly (`python -I`)** cho Windows Service (bỏ qua biến môi trường `PYTHONPATH`, user site-packages và thư mục làm việc hiện tại để tránh nạp mã giả mạo):

```powershell
"C:\Program Files\OGK\.venv\Scripts\python.exe" -I -m agent.service
```

### 2. Phân quyền tài khoản Windows & Bảo vệ vật lý (F-06, F-16)

- **Tài khoản trẻ là `Standard User`:** Không cấp quyền `Administrator` cho trẻ; phụ huynh dùng tài khoản `Administrator` riêng có mật khẩu mạnh.
- **Bảo vệ BIOS/UEFI và ổ đĩa:** Đặt mật khẩu BIOS/UEFI (ngăn tua đồng hồ BIOS khi offline và ngăn đổi thứ tự boot), bật **Secure Boot**, tắt **USB Boot**, và bật **BitLocker** (ngăn truy cập/sửa SQLite cục bộ từ USB Live Boot).

### 3. Khóa Proxy `HKCU`, tắt DoH trình duyệt & Windows Firewall (F-04, F-05)

Chạy bằng PowerShell với quyền **Administrator** trên máy thử nghiệm:

```powershell
# 1. Khóa cài đặt Proxy theo từng user (HKCU) — ép dùng chính sách toàn máy (HKLM)
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxySettingsPerUser /t REG_DWORD /d 0 /f

# 2. Tắt DNS-over-HTTPS (DoH) tích hợp trong Chrome, Edge và Firefox
reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /v Enabled /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /v Locked /t REG_DWORD /d 1 /f
```

- **Quản lý Extension trình duyệt:** Cấu hình Group Policy `ExtensionInstallBlocklist` (`["*"]`) kết hợp `ExtensionInstallAllowlist` cho các tiện ích học tập được phụ huynh duyệt nhằm ngăn trẻ tự cài Extension VPN/Proxy vượt lọc DNS.
- **Windows Defender Firewall (Outbound):** Sau khi `OGKAgent` đã chạy ổn định DNS Proxy trên `127.0.0.1:53` và `[::1]:53`, chặn outbound UDP/TCP cổng `53` và `853` (DoT/DoQ) đối với các tiến trình không phải `C:\Program Files\OGK\.venv\Scripts\python.exe` để ép lưu lượng DNS đi qua bộ lọc OGK.
- **Tách phiên màn hình trẻ (`/child-view` — F-13):** Mở màn hình trẻ trên thiết bị của trẻ bằng mã xem chỉ-đọc riêng. Nếu mở trên cùng trình duyệt phụ huynh vừa sử dụng, hãy **Đăng xuất** tài khoản phụ huynh trước khi giao máy cho trẻ.

> **Giới hạn kỹ thuật được thừa nhận minh bạch (Phụ lục M3):** Local DNS Proxy không thể chặn triệt để các đường hầm mã hóa ở tầng ứng dụng (VPN thương mại, Web Proxy, TLS 1.3 ECH) hoặc kịch bản tấn công vật lý (Safe Mode with Networking, USB Live Boot nếu chưa bật BIOS password/BitLocker). Khi mất mạng quá 3 ngày, chế độ `fail_open_limited` chủ động không khóa cứng để tránh khóa oan trẻ nếu mạng gia đình hỏng kéo dài.

## Demo giao diện giả lập

```powershell
node tests/demo_server.mjs 8765
```

Mở `http://127.0.0.1:8765/index.html` trên cùng máy. Terminal hiện `[L6][web] MOCK ONLY`, trang có banner **DEMO GIẢ LẬP**. Server demo phục vụ trực tiếp [integration.mjs](dashboard/integration.mjs) thật và dùng định dạng **CONTRACT v1.0** trong RAM. Dùng email mẫu `parent@example.test`, tên hiển thị giả và mật khẩu giả ≥ 10 ký tự chỉ cho demo, không dùng mật khẩu thật.

1. Đăng ký / Đăng nhập → xem hồ sơ/thiết bị giả, tạo mã `DEMO1234` (không ghép Agent thật).
2. Luật dùng máy → điền người đặt luật, tô lịch, xác nhận, Lưu → audit giả (`old_val`/`new_val`).
3. Báo cáo ngày/tuần → màn hình trẻ (chế độ chỉ-đọc `credentials: 'omit'`) → Đồng ý/Từ chối yêu cầu giả.
4. Khóa/Mở/+15 phút chỉ trả HTTP giả, **không khóa Windows**. Xóa hai bước chỉ xóa RAM giả. Dùng Chrome/Edge có `confirm` và `prompt`.
5. Ctrl+C dừng; chạy lại khôi phục dữ liệu mẫu.

Máy chủ demo chỉ bind loopback, không liên hệ Agent hoặc bên thứ ba. Không dùng demo để chứng minh khóa ≤ 5s, HMAC, offline hay tỷ lệ chặn.

## Test và M4

```powershell
node --test tests/test_dashboard_ping.mjs tests/test_dashboard_l1.mjs tests/test_dashboard_l2.mjs tests/test_dashboard_l4.mjs tests/test_dashboard_l5.mjs tests/test_l6_demo.mjs
.\.venv\Scripts\python.exe -m pytest tests -v
.\.venv\Scripts\python.exe tests/measure_m4.py --help
```

[Hướng dẫn M4](docs/M4_TUAN.md) có lệnh CPU/RAM, DNS và flow ≥ 30 mẫu/nhóm. Flow chỉ chạy trên VM/thiết bị thử nghiệm sau khi ghép observer thật. Template cố ý dừng; HTTP 2xx không chứng minh thiết bị đã áp dụng.

## Chạy hệ thống đầy đủ

- **Máy Server (Linux/Windows):** cài `pip install -r server/requirements.txt`, đặt `OGK_JWT_SECRET` & `OGK_MASTER_KEY`, chạy `uvicorn server.main:app --host 0.0.0.0 --port 8000` (tự phục vụ luôn Dashboard tại `/`).
- **Máy trẻ (Windows 10/11):** cài `pip install -r agent/requirements.txt pystray Pillow`, ghép đôi bằng `python -m agent.service --server-url http://<IP-Server>:8000 --enroll <MA_8_KY_TU>`, chạy Service (`python -m agent.service --dev ...` hoặc cài Windows Service `install`/`start`) và chạy Tray UI trong phiên User của trẻ (`python -m agent.tray` với `OGK_LOCAL_TOKEN`). Không chạy Tray dưới `SYSTEM` và không đưa token vào log/query URL.

Tài liệu: [Hợp đồng giao tiếp](docs/CONTRACT.md), [Mô hình mối đe dọa](docs/THREATMODEL.md), [Quyền riêng tư](docs/PRIVACY.md), [5 kịch bản tích hợp](docs/L6_INTEGRATION.md), [Hướng dẫn đo M4](docs/M4_TUAN.md), [Kịch bản video 6:30](docs/DEMO_SCRIPT.md), [Khai báo AI](docs/AI_USAGE.md).

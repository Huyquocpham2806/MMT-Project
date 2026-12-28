# OGK — Đồng hành cùng trẻ quản lý thời gian dùng máy

Ứng dụng hỗ trợ phụ huynh quản lý thời gian sử dụng máy tính, ứng dụng và truy cập web cho trẻ 6–11 tuổi theo triết lý **minh bạch, đồng hành, không theo dõi lén**:
- Biểu tượng khay hệ thống luôn hiển thị; khi bị chặn hoặc hết giờ luôn giải thích rõ lý do và người đặt luật.
- Chỉ thu thập tên ứng dụng đang mở ở cửa sổ chính, tên miền cấp 2, thời lượng và dấu thời gian UTC — tuyệt đối không lưu URL đầy đủ, tiêu đề cửa sổ, phím gõ, ảnh chụp màn hình hay nội dung cá nhân.
- Luôn miễn chặn cổng giáo dục, tổng đài bảo vệ trẻ em (`111.gov.vn`) và các tiến trình hệ thống thiết yếu.

## Kiến trúc dự án

- **`agent/`**: Windows Agent gồm Service lõi (`service.py`), bộ đếm thời gian (`timekeeper.py` dùng `time.monotonic()`, lịch tuần 7×48, chống chỉnh giờ), chặn ứng dụng (`appctl.py`), lọc DNS cục bộ (`dnsproxy.py` + `data/categories.csv`), giao tiếp Windows (`platform_win.py`), đồng bộ bảo mật (`sync.py`), và giao diện người dùng khay hệ thống (`agent/tray/`).
- **`server/`**: FastAPI + SQLAlchemy + SQLite WAL (`main.py`, `routes_*.py`, `security.py`, `models.py`), xác thực Argon2id + JWT HttpOnly + CSRF, WebSocket `/ws/agent`, ký chính sách HMAC-SHA256, tách quyền chỉ-đọc `/child-view/*`, và phục vụ trực tiếp giao diện web tại `/`.
- **`common/`**: Schema dữ liệu dùng chung (`schemas.py`), ký/xác thực HMAC (`policy_sign.py`), cấu hình TLS Cert Pinning (`tls.py`) và định dạng log (`logging_cfg.py`).
- **`dashboard/`**: Giao diện web cho phụ huynh và màn hình minh bạch cho trẻ (HTML/CSS/JS thuần, `Chart.js` lưu cục bộ trong `dashboard/vendor/`, không dùng CDN ngoài).
- **`data/`**: Danh mục tên miền an toàn (`categories.csv` dùng cho lọc 6 nhóm nội dung, `test_domains.csv` dùng cho kiểm thử).
- **`tests/`**: Bộ kiểm thử tự động cho Python (`pytest`) và Dashboard (`node --test`).

## Hướng dẫn chạy hệ thống

### 1. Máy Server (Linux hoặc Windows)

```bash
python3 -m venv .venv
source .venv/bin/activate        # Trên Windows: .\.venv\Scripts\Activate.ps1
pip install -r server/requirements.txt
uvicorn server.main:app --host 0.0.0.0 --port 8000
```

Mở trình duyệt tại `http://127.0.0.1:8000/` (hoặc `http://<IP-Server>:8000/` trên điện thoại/máy cùng mạng) để đăng ký tài khoản phụ huynh, tạo hồ sơ trẻ và lấy **mã ghép đôi 8 ký tự** (kèm sẵn 3 lệnh chạy cho máy trẻ).

*(Khi triển khai thực tế, đặt biến môi trường `OGK_JWT_SECRET` và `OGK_MASTER_KEY` thay vì dùng khóa tạm.)*

### 2. Máy trẻ (Windows 10/11 — PowerShell quyền Administrator)

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r agent\requirements.txt cryptography pystray Pillow

# Bước 1: Ghép đôi bằng mã 8 ký tự lấy từ Dashboard
.\.venv\Scripts\python.exe -m agent.service --enroll <MA_8_KY_TU> --server-url http://<IP-Server>:8000

# Bước 2: Chạy chế độ thử nghiệm trực tiếp (tự bật Tray UI + lọc DNS 127.0.0.1:53)
.\.venv\Scripts\python.exe -m agent.service --dev --server-url http://<IP-Server>:8000 --dns-port 53 --manage-system-dns
```

- **Khôi phục sạch máy trẻ** (trả DNS/Firewall/hosts về mặc định và xóa ghép đôi cũ):
  ```powershell
  .\.venv\Scripts\python.exe -m agent.service --reset
  ```
- **Chạy ở chế độ Windows Service nền (triển khai thật):**
  ```powershell
  .\.venv\Scripts\python.exe -m agent.service install
  .\.venv\Scripts\python.exe -m agent.service --configure-recovery
  .\.venv\Scripts\python.exe -m agent.service start
  ```

## Gia cố hệ thống Windows khi triển khai thật

Chạy trong PowerShell quyền **Administrator** trên máy của trẻ (dùng tài khoản `Standard User` cho trẻ, đặt mã nguồn trong `C:\Program Files\OGK`):

```powershell
# Khóa quyền ghi thư mục cài đặt và thư mục dữ liệu
icacls "C:\Program Files\OGK" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX"
icacls "C:\ProgramData\OGK" /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F"

# Khóa cấu hình Proxy theo người dùng & tắt DNS-over-HTTPS (DoH) trình duyệt
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxySettingsPerUser /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\Microsoft\Edge" /v DnsOverHttpsMode /t REG_SZ /d off /f
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /v Enabled /t REG_DWORD /d 0 /f
reg add "HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS" /v Locked /t REG_DWORD /d 1 /f
```

## Chạy kiểm thử tự động

```bash
# Kiểm thử Python (Agent, Server, Sync, E2E)
.venv/bin/python -m pytest tests -v

# Kiểm thử Dashboard JS
node --test tests/test_*.mjs

# Kiểm tra lint Python
.venv/bin/ruff check agent server common tests
```

## Tài liệu

- [Hợp đồng giao tiếp API (CONTRACT)](docs/CONTRACT.md)
- [Mô hình mối đe dọa & An ninh (THREATMODEL)](docs/THREATMODEL.md)
- [Chính sách quyền riêng tư & Minh bạch (PRIVACY)](docs/PRIVACY.md)
- [Nhật ký sử dụng AI (AI_USAGE)](docs/AI_USAGE.md)

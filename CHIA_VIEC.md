# BẢNG CHIA VIỆC ĐỒ ÁN OGK – SPRINT 3 TUẦN (HUY · DƯƠNG · TUẤN)

> **Triết lý bắt buộc của đồ án:** Công cụ đồng hành cùng trẻ 6–11 tuổi, minh bạch hai chiều (**NT1–NT6**), **KHÔNG phải phần mềm theo dõi lén**.
> **Mục tiêu tiến độ:** Hoàn thành trọn vẹn trong **03 tuần** (rút ngắn 50% từ khung 6 tuần).
> **Khi vibe code với AI:** Luôn đính kèm `AGENTS.md` + `docs/CONTRACT.md` vào câu lệnh prompt.

---

## PHẦN 1. PIPELINE TOÀN HỆ THỐNG & CÁC LUỒNG CHẠY (L0 → L6)

### 1.1. Sơ đồ kiến trúc & phân công 3 tầng độc lập
```text
+===================================================================================================+
|                                     TRÌNH DUYỆT (ĐIỆN THOẠI / PC)                                 |
|                                       [ KHỐI C - TUẤN PHỤ TRÁCH ]                                 |
|   - Dashboard Phụ huynh: tạo trẻ, lấy mã 8 ký tự, Quota, lịch 7x48, nút Khóa/Mở/+15p, báo cáo     |
|   - Màn hình của Trẻ (/child-view): "Hôm nay em đã dùng gì", Nhật ký đổi luật (Audit)             |
+------------------------|--------------------------------------------------|-----------------------+
                         | HTTPS (Cookie JWT HttpOnly + CSRF)               | HTTPS GET
                         v                                                  v
+===================================================================================================+
|                                   MÁY CHỦ ĐIỀU PHỐI (OGK-SERVER)                                  |
|                              FastAPI + Uvicorn + SQLAlchemy + SQLite (WAL)                        |
|                                    [ KHỐI B - HUY PHỤ TRÁCH ]                                     |
|   - Auth & Bảo mật: Argon2id, JWT (parent/child_view/admin), Rate-limit, Chống IDOR, Audit Log    |
|   - /enroll/code, /enroll, /heartbeat (60s), /policy (HMAC-SHA256), /events (idempotency_key)     |
|   - WebSocket /ws/agent (đẩy lệnh khẩn < 5s), /reports, /requests, tự xóa sau 90 ngày             |
+------------------------|--------------------------------------------------|-----------------------+
                         | HTTPS (Bearer Token + Cert Pinning)              | WebSocket <5s
                         v                                                  v
+===================================================================================================+
|                               MÁY TÍNH CỦA TRẺ (WINDOWS 10/11 - OGK-AGENT)                        |
|   +-------------------------------------------------------------------------------------------+   |
|   | A1. Cổng giao tiếp mạng (`agent/sync.py`)                         [ HUY PHỤ TRÁCH ]       |   |
|   | - Ghép đôi mã 8 ký tự → nhận Token & secret_device (DPAPI/ACL)                            |   |
|   | - Heartbeat 60s, tải & verify HMAC Policy, đệm Events SQLite offline, giữ WebSocket       |   |
|   +-------------------------------------------------------------------------------------------+   |
|                                                |                                                  |
|   +-------------------------------------------------------------------------------------------+   |
|   | A2. Windows Service quyền SYSTEM                                  [ DƯƠNG PHỤ TRÁCH ]     |   |
|   | - `timekeeper.py`: đếm giờ `time.monotonic()`, chống chỉnh lùi giờ, lịch 7x48             |   |
|   | - `appctl.py`: quét `psutil` + băm SHA-256 file .exe -> chặn app kể cả khi đổi tên        |   |
|   | - `dnsproxy.py` (127.0.0.1:53): lọc domain + subdomain, ép SafeSearch, miễn chặn 111/trường|   |
|   +-------------------------------------------------------------------------------------------+   |
|                                                ^                                                  |
|                                                | IPC nội bộ 127.0.0.1:47800 (X-OGK-Local-Token)   |
|                                                v                                                  |
|   +-------------------------------------------------------------------------------------------+   |
|   | A3. Tray UI phiên User của trẻ (`agent/tray/`)                    [ TUẤN PHỤ TRÁCH ]      |   |
|   | - Icon khay luôn hiện (không hiện được → Agent tự dừng, không chạy ẩn)                    |   |
|   | - Đồng hồ đếm ngược, cảnh báo 10/5/1p + 60s ân hạn, popup giải thích lý do + ai đặt luật  |   |
|   | - Nút "Xin thêm giờ", "Em nghĩ trang này bị chặn nhầm", màn hình "App ghi nhận gì về em"   |   |
|   +-------------------------------------------------------------------------------------------+   |
+===================================================================================================+
```

### 1.2. Ý nghĩa 6 luồng tính năng (L0 → L5) & Hoàn thiện (L6)
| Ký hiệu | Tên luồng | Tiêu chí "XONG" |
|---|---|---|
| **L0** | **Hello Pipeline** | Web/Test gọi `/ping` ↔ Server ↔ Agent `sync.py` cùng in log `[L0]`. Server có sẵn mock API để Dương & Tuấn ghép nối song song. |
| **L1** | **Ghép đôi & Heartbeat** | Tạo trẻ → sinh mã 8 ký tự (hạn 10 phút, dùng 1 lần) → Agent `/enroll` nhận token + `secret_device` → gửi `/heartbeat` mỗi 60s → Web báo Online. |
| **L2** | **Đổi luật & Ký HMAC** | Web chỉnh Quota/lịch 7×48/chặn → Server tăng `policy_version`, ký HMAC-SHA256, ghi `audit_log` → Agent tải & verify HMAC trong ≤ 60s. |
| **L3** | **Thực thi luật trên Windows** | Đếm giờ `monotonic` (chống lùi giờ 3h), khóa đúng hạn (ân hạn 60s), đổi tên `notepad.exe` → `game.exe` vẫn chặn bằng SHA-256, DNS Proxy chặn + SafeSearch + popup giải thích lý do. |
| **L4** | **Báo cáo & Minh bạch** | Agent đẩy event 7 trường (tên miền cấp 2, không URL đầy đủ) + `idempotency_key`; mất mạng đệm SQLite, có mạng đồng bộ không trùng; Web + `/child-view` lên cùng số liệu; xóa dữ liệu / 90 ngày. |
| **L5** | **Lệnh khẩn & Trẻ lên tiếng** | Web bấm Khóa/Mở/+15p → WS `/ws/agent` thực thi < 5s; trẻ gửi "Xin thêm giờ" / "Báo chặn nhầm" → phụ huynh duyệt ngay. |
| **L6** | **Bảo mật, Đo đạc & Hồ sơ** | TLS + Cert Pinning, AES-GCM, 15 unit test + 5 integration test, `BaoCaoKyThuatMang.pdf` (M1–M6 + Wireshark), `THREATMODEL.md`, `PRIVACY.md`, `BaoCao.docx`, `README.md` (cài 15p), `demo/video.mp4`. |

---

## PHẦN 2. LỘ TRÌNH TRIỂN KHAI 03 TUẦN (SPRINT TIMELINE)

| Giai đoạn | Mục tiêu & Cột mốc | Việc theo ngày |
|---|---|---|
| **TUẦN 1**<br>*Nền tảng & MVP* | **MỐC 1 (Ngày 6–7):** Agent gửi mã 8 số → Server cấp token → Agent gửi Heartbeat 60s về Server. | - **Ngày 1–2:** Huy chốt Data Model (Pydantic) & `docs/CONTRACT.md` + dựng khung Server L0. Dương setup `pywin32`. Tuấn dựng layout HTML/Tailwind + dữ liệu tên miền an toàn.<br>- **Ngày 3–5:** Huy làm SQLite WAL, `/auth` (Argon2id + JWT), `/children`, `/enroll`, `/heartbeat` + `agent/sync.py`. Dương làm `psutil` + SHA-256 + `monotonic`. Tuấn dựng Tray UI (`pystray`).<br>- **Ngày 6–7:** Tích hợp **MỐC 1**. |
| **TUẦN 2**<br>*Chặn lõi & Realtime* | **MỐC 2 (Ngày 13–14):** Đổi tên `notepad.exe` → `game.exe` bị chặn ngay; lùi giờ Windows 3h quota không tăng; bấm Khóa trên web máy con khóa < 5s. | - **Ngày 8–10:** Dương dựng DNS Proxy `127.0.0.1:53` (chặn domain + SafeSearch) & Windows Service. Huy làm `common/policy_sign.py` (HMAC), WebSocket `/ws/agent` (<5s), offline queue `idempotency_key`, `/reports`.<br>- **Ngày 11–12:** Tuấn làm lưới 7×48, popup ân hạn 60s, nút "Xin thêm giờ", `/child-view`. Dương nối IPC `127.0.0.1:47800`.<br>- **Ngày 13–14:** Tích hợp **MỐC 2**. |
| **TUẦN 3**<br>*Đo đạc, Test, Hồ sơ & Vấn đáp* | **HOÀN TẤT NỘP BÀI:** Đủ code sạch, 20 test, video 5–7p, báo cáo, cài máy sạch 15p. | - **Ngày 15–16:** Dương bắt gói Wireshark (M1) + đo độ trễ p50/p95 (M4) + 7 bypass (M3). Tuấn viết 15 unit test + 5 integration test + chạy test 50 tên miền. Huy viết `THREATMODEL.md` & `PRIVACY.md` + hoàn thiện TLS/AES-GCM.<br>- **Ngày 17–18:** Tuấn quay `demo/video.mp4` (5–7p). Huy + Tuấn chốt `BaoCao.docx` (20–30 trang). Dương chốt `BaoCaoKyThuatMang.pdf` (M1–M6).<br>- **Ngày 19:** Đóng gói sạch, test `README.md` cài máy ảo sạch trong 15 phút.<br>- **Ngày 20–21:** **Mock Defense** (3 người vấn đáp chéo). |

---

## PHẦN 3. PHÂN CÔNG CHI TIẾT TỪNG THÀNH VIÊN

### 3.1. NGUYỄN QUỐC HUY (Nhóm trưởng – Lead Server, Architecture & Security)
* **Vùng code sở hữu:** `server/`, `agent/sync.py`, `common/`, `docs/CONTRACT.md`, `docs/THREATMODEL.md`, `docs/PRIVACY.md`.
* **Checklist việc cần làm:**
  1. **Tuần 1 (Ngày 1–7):**
     - [ ] Chốt `docs/CONTRACT.md` (v1.0) + Pydantic models trong `common/schemas.py`.
     - [ ] Dựng FastAPI + SQLAlchemy + SQLite (`WAL mode` + `busy_timeout=5000`) trong `server/`. Tạo `/ping` và mock API cho toàn hệ thống ngay Ngày 2.
     - [ ] Xác thực `/auth/register`, `/auth/login`, `/auth/logout`, `/auth/me`: Argon2id (pass ≥ 10 ký tự), JWT trong Cookie `HttpOnly` + CSRF token, phân quyền 3 vai trò (`parent`, `child_view`, `admin`), khóa 15' sau 5 lần sai, rate-limit IP.
     - [ ] Chống IDOR: lọc `parent_id = current_user.id` ở tầng DB cho mọi truy vấn trẻ/thiết bị.
     - [ ] `/children`, `/enroll/code` (8 ký tự, hạn 10 phút, 1 lần), `/enroll` (cấp `device_id`, `access_token` 15', `refresh_token`, `secret_device` 32 byte, ghi `audit_log`).
     - [ ] `/heartbeat` (60s) + `agent/sync.py` (ghép đôi, lưu token/secret DPAPI/ACL, gửi heartbeat).
  2. **Tuần 2 (Ngày 8–14):**
     - [ ] `common/policy_sign.py`: canonical JSON + HMAC-SHA256 + `hmac.compare_digest`.
     - [ ] `PUT /children/{id}/policy`, `GET /policy`, ghi `audit_log` (ai, lúc nào, IP, cũ → mới) + auto-sync & verify HMAC trong `agent/sync.py`.
     - [ ] `WS /ws/agent` + `POST /children/{id}/commands` đẩy lệnh `lock`, `unlock`, `add_time`, `purge` < 5 giây.
     - [ ] `POST /events` (validate đúng 7 trường, từ chối URL đầy đủ, chống trùng bằng `idempotency_key`) + hàng đợi SQLite offline trong `agent/sync.py`.
     - [ ] `/reports`, `/child-view/{id}/today`, `/requests`, `DELETE /children/{id}/data`, tác vụ tự xóa event quá 90 ngày.
  3. **Tuần 3 (Ngày 15–21):**
     - [ ] TLS + Certificate Pinning trong `agent/sync.py`; mã hóa `secret_device` bằng AES-GCM (key từ biến môi trường `OGK_MASTER_KEY`).
     - [ ] Viết `docs/THREATMODEL.md` (STRIDE ≥ 8 kịch bản, bắt buộc có *"trẻ tấn công"* & *"lạm dụng stalkerware"* + checklist ASVS).
     - [ ] Viết `docs/PRIVACY.md` (Nghị định 13/2023: bảng dữ liệu – mục đích – thời hạn 90 ngày – người xem + bản dễ hiểu cho trẻ).
     - [ ] Viết unit tests cho các module server/sync + review PR của Dương & Tuấn + chủ trì Mock Defense.

---

### 3.2. DƯƠNG (Lead Windows Agent & Network Engineering)
* **Vùng code sở hữu:** `agent/service.py`, `agent/timekeeper.py`, `agent/appctl.py`, `agent/dnsproxy.py`, `agent/platform_win.py`, `docs/BaoCaoKyThuatMang.pdf`.
* **Checklist việc cần làm:**
  1. **Tuần 1 (Ngày 1–7):**
     - [ ] Setup máy ảo Windows 10/11 (1 tài khoản `Admin`, 1 `Standard User` cho trẻ, chụp snapshot), cài `pywin32`, `psutil`, `dnslib`.
     - [ ] Khung Windows Service (`LocalSystem`, `sc failure` tự restart, ACL `ProgramData` chỉ `SYSTEM` + `Administrators`, lưu bí mật DPAPI).
     - [ ] `agent/appctl.py`: quét tiến trình `psutil` + băm SHA-256 file `.exe` (có cache theo path + mtime) → chặn app kể cả khi đổi tên `notepad.exe` → `game.exe`; tuyệt đối không đụng tiến trình Windows hệ thống.
     - [ ] `agent/timekeeper.py`: đếm thời gian bằng `time.monotonic()`, trừ lúc khóa/idle > 5p, chống chỉnh lùi giờ hệ thống (so sánh `monotonic` với `time.time()` & `server_ts`), lịch tuần 7×48.
  2. **Tuần 2 (Ngày 8–14):**
     - [ ] `agent/dnsproxy.py` (`127.0.0.1:53` dùng `dnslib`): chặn domain + wildcard subdomain theo thứ tự `Exempt > Allowed > Blocked > Category`; ép SafeSearch (`forcesafesearch.google.com`, `strict.bing.com`); miễn chặn vĩnh viễn cổng trường học & tổng đài `111`; chặn DoH phổ biến / canary & watchdog khôi phục DNS nếu bị đổi sang `8.8.8.8`.
     - [ ] Nối IPC HTTP nội bộ `127.0.0.1:47800` kèm `X-OGK-Local-Token` với Tray UI của Tuấn (nhận `idle_sec`, báo cảnh báo 10/5/1p + 60s ân hạn, gửi lý do chặn). Kiểm tra NT1: nếu có user đăng nhập mà Tray UI không chạy → Agent tự dừng.
     - [ ] Đọc Policy từ cache SQLite cục bộ khi khởi động offline (`fail_open_limited`, 3 ngày) và phát sinh sự kiện 7 trường (tên miền cấp 2) đẩy qua `sync.py`.
  3. **Tuần 3 (Ngày 15–21):**
     - [ ] Hoàn thiện `docs/BaoCaoKyThuatMang.pdf` đủ **M1 → M6**:
       - M1: Sơ đồ gói tin + ảnh chụp Wireshark thực tế.
       - M2: Bảng so sánh 4 phương án (`hosts`, `DNS Proxy`, `HTTP(S) Proxy`, `WFP`).
       - M3: Thử nghiệm ≥ 7 đường bypass trên máy ảo (đổi DNS, DoH, DoT, VPN, IP trực tiếp, Safe Mode, USB/kill).
       - M4: Đo hiệu năng CPU/RAM & độ trễ DNS `p50`/`p95`, độ trễ khóa (≥ 30 mẫu/phép đo).
       - M5 & M6: Chịu lỗi (mất mạng, sập server, kill agent) & đồng bộ thời gian (`monotonic` + `server_ts`).

---

### 3.3. TUẤN (Lead UI/UX, Testing & Integration)
* **Vùng code sở hữu:** `dashboard/`, `agent/tray/`, `data/`, `tests/`, `docs/BaoCao.docx`, `docs/AI_USAGE.md`, `README.md`, `demo/video.mp4`.
* **Checklist việc cần làm:**
  1. **Tuần 1 (Ngày 1–7):**
     - [ ] Dữ liệu tên miền an toàn (`data/categories.csv` ≥ 200 domain 6 nhóm; `data/test_domains.csv` 50 domain trong đó có 20 miền giáo dục VN — **cấm tuyệt đối tên miền người lớn**).
     - [ ] Giao diện Web Dashboard responsive (`dashboard/`): HTML/CSS/JS hoặc Jinja2+HTMX+Tailwind/Chart.js tải cục bộ (**không CDN bên thứ 3**). Trang Đăng nhập/Đăng ký, tạo trẻ, nút "Thêm máy" hiện mã 8 ký tự đếm ngược 10 phút, bảng thiết bị Online/Offline.
     - [ ] Khung Tray UI (`agent/tray/` bằng `pystray` + `tkinter`): luôn hiện icon ở khay hệ thống kèm thông điệp minh bạch.
  2. **Tuần 2 (Ngày 8–14):**
     - [ ] Web Cấu hình luật: Quota ngày thường/cuối tuần, **ma trận lịch tuần 7×48** kéo chọn được trên cả PC & điện thoại, chặn app/domain, SafeSearch, bảng `audit_log`.
     - [ ] Hoàn thiện Tray UI nối `127.0.0.1:47800`: đo idle (`GetLastInputInfo`), đồng hồ đếm ngược, cảnh báo 10/5/1p + popup **60 giây ân hạn** → `LockWorkStation()`, cửa sổ giải thích lý do + ai đặt luật (NT4), nút **"Xin thêm giờ"** & **"Em nghĩ trang này bị chặn nhầm"** (NT3), màn hình **"App ghi nhận gì về em"**.
     - [ ] Trang Báo cáo phụ huynh (Chart.js cục bộ: ngày/tuần, Top 10 app/domain, số lần chặn), nút Khóa ngay / Mở / +15 phút, duyệt yêu cầu của trẻ, nút "Xóa toàn bộ dữ liệu" (xác nhận 2 bước), và màn hình `/child-view` cho trẻ.
  3. **Tuần 3 (Ngày 15–21):**
     - [ ] Gom đủ tối thiểu **15 unit tests + 5 integration tests** trong `tests/` + script test 50 tên miền (0% false positive trên 20 miền giáo dục, ≥95% chặn đúng).
     - [ ] Quay `demo/video.mp4` (5–7 phút, thuyết minh tiếng Việt).
     - [ ] Tổng hợp `docs/BaoCao.docx` (20–30 trang, có bảng % đóng góp), cập nhật `docs/AI_USAGE.md`, viết `README.md` và test tự cài trên máy ảo sạch trong **≤ 15 phút**.

---

## PHẦN 4. QUY ƯỚC LOG, VIBE CODE & VẤN ĐÁP CÁ NHÂN

### 4.1. Định dạng Log thống nhất theo luồng
Mọi log chính in theo mẫu `[L<số>][agent|server|web] nội dung`, ví dụ:
* `[L0][server] Ping OK`
* `[L1][server] Device dev_01 enrolled for child ch_01, audit recorded`
* `[L2][agent ] Policy v5 HMAC verified OK, applied`
* `[L3][agent ] Blocked domain example-game.test by rule category:games`
* `[L5][server] Pushed urgent command LOCK to dev_01 via WebSocket in 0.12s`

### 4.2. Quy tắc Vibe Code (Standup 15 phút mỗi tối do Huy chủ trì)
1. Đính kèm `AGENTS.md` + `docs/CONTRACT.md` vào mọi prompt AI.
2. Không merge code hộp đen: người viết phải giải thích được (1) luồng chạy, (2) lý do chọn thư viện, (3) nhược điểm/giới hạn.
3. Sau khi dùng AI, ghi 1 dòng vào `docs/AI_USAGE.md`.

### 4.3. Trọng tâm Vấn đáp cá nhân từng người
* **HUY:** Vì sao chọn SQLite WAL (`busy_timeout=5000`)? Xử lý mất mạng 3 ngày & `idempotency_key` chống trùng thế nào? Argon2id, JWT, chống IDOR ở tầng DB, HMAC-SHA256, AES-GCM, TLS/Cert Pinning.
* **DƯƠNG:** DNS Proxy `127.0.0.1:53`, rewrite CNAME SafeSearch, xử lý DoH/canary & watchdog DNS `8.8.8.8`; vì sao phải băm SHA-256 thay vì chỉ so tên `.exe`; `Session 0` isolation & IPC `127.0.0.1:47800`; `time.monotonic()` chống lùi giờ.
* **TUẤN:** 6 nguyên tắc minh bạch NT1–NT6 thể hiện ở đâu trong UI & code? Danh sách miễn chặn 111 & trường học; đo p50/p95 và test dương tính giả 0% trên 20 miền giáo dục.

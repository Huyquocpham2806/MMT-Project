# BẢNG CHIA VIỆC ĐỒ ÁN OGK – NHÓM 3 NGƯỜI (HUY · DƯƠNG · TUẤN)

> **Triết lý bắt buộc của đồ án:** Công cụ đồng hành cùng trẻ 6–11 tuổi, minh bạch hai chiều, **KHÔNG phải phần mềm theo dõi lén**.
> **Khi vibe code với AI:** Luôn đính kèm `AGENTS.md` + `docs/CONTRACT.md` vào câu lệnh prompt.

---

## PHẦN 1. PIPELINE TOÀN HỆ THỐNG CHI TIẾT (ĐỌC 5 PHÚT HIỂU NGAY)

### 1.1. Sơ đồ kiến trúc & đường đi dữ liệu toàn hệ thống

```
+===================================================================================================+
|                                     TRÌNH DUYỆT (ĐIỆN THOẠI / PC)                                 |
|                                       [ KHỐI C - TUẤN PHỤ TRÁCH ]                                 |
|                                                                                                   |
|   +-----------------------------------------+         +---------------------------------------+   |
|   | 1. Web Phụ Huynh (Dashboard)            |         | 2. Màn hình của Trẻ (/child-view)     |   |
|   | - Tạo trẻ, lấy mã ghép đôi 8 ký tự      |         | - "Hôm nay em đã dùng gì"             |   |
|   | - Đặt Quota ngày, Lịch tuần 7x48 ô      |         | - Xem nhật ký ai đã đổi luật (Audit)  |   |
|   | - Chặn/Cho phép App & Tên miền          |         | - Cùng số liệu với bố mẹ, chữ dễ đọc  |   |
|   | - Nút khẩn: Khóa ngay / Mở / +15 phút   |         +---------------------------------------+   |
|   | - Duyệt yêu cầu xin giờ, Xóa dữ liệu    |                             |                       |
|   +-----------------------------------------+                             |                       |
+------------------------|--------------------------------------------------|-----------------------+
                         | (1) Đặt luật / Lệnh khẩn                         | (7) Xem minh bạch
                         |     HTTPS (Cookie + CSRF)                        |     HTTPS GET
                         v                                                  v
+===================================================================================================+
|                                   MÁY CHỦ ĐIỀU PHỐI (OGK-SERVER)                                  |
|                              FastAPI + Uvicorn + SQLAlchemy + SQLite                              |
|                                    [ KHỐI B - HUY PHỤ TRÁCH ]                                     |
|                                                                                                   |
|   +-------------------------------------------------------------------------------------------+   |
|   | Tầng API & Bảo mật: Argon2id, Rate-limit, Chống IDOR (lọc parent_id), Ghi Audit Log       |   |
|   | - /auth, /children, /enroll/code, /enroll     - /policy (tăng version + đóng dấu HMAC)    |   |
|   | - /heartbeat (nhận trạng thái mỗi 60s)        - /events (chống trùng bằng idempotency_key)|   |
|   | - /reports, /audit, /requests                 - WebSocket /ws/agent (đẩy lệnh khẩn < 5s)  |   |
|   +-------------------------------------------------------------------------------------------+   |
|   | Cơ sở dữ liệu SQLite (WAL): parents, children, devices, policies, events, audit_log       |   |
|   +-------------------------------------------------------------------------------------------+   |
+------------------------|--------------------------------------------------|-----------------------+
                         | (2) Đồng bộ Heartbeat 60s / Tải Policy (HMAC)    | (3) Đẩy lệnh khẩn <5s
                         |     Gửi lô Events / Gửi yêu cầu của trẻ          |     qua WebSocket
                         v     HTTPS (Bearer Token + Cert Pinning)          v
+===================================================================================================+
|                               MÁY TÍNH CỦA TRẺ (WINDOWS 10/11 - OGK-AGENT)                        |
|                                                                                                   |
|   +-------------------------------------------------------------------------------------------+   |
|   | A1. Cổng giao tiếp mạng (`agent/sync.py`)                         [ HUY PHỤ TRÁCH ]       |   |
|   | - Ghép đôi bằng mã 8 ký tự -> nhận Token & Khóa bí mật thiết bị (lưu DPAPI/ACL)           |   |
|   | - Gửi nhịp tim (Heartbeat) mỗi 60s; thấy lệch policy_version thì tải Policy mới           |   |
|   | - Kiểm tra chữ ký HMAC (sai từ chối ngay); giữ kết nối WebSocket; đệm Events khi mất mạng |   |
|   +-------------------------------------------------------------------------------------------+   |
|                                                |                                                  |
|                                                v (4) Giao luật đã xác thực & lệnh khẩn            |
|   +-------------------------------------------------------------------------------------------+   |
|   | A2. Dịch vụ nền Windows Service - Chạy quyền SYSTEM               [ DƯƠNG PHỤ TRÁCH ]     |   |
|   | - Bộ đếm giờ (`timekeeper.py`): dùng `time.monotonic()`, trừ lúc khóa/idle >5p, lịch 7x48 |   |
|   |   + Chống chỉnh đồng hồ Windows (so sánh monotonic với giờ hệ thống và `server_ts`)       |   |
|   | - Kiểm soát App (`appctl.py`): quét tiến trình + mã băm SHA-256 -> tắt app cấm            |   |
|   | - Lọc Web (`dnsproxy.py` tại 127.0.0.1:53): chặn domain + subdomain, ép SafeSearch,       |   |
|   |   luôn miễn chặn cổng trường học & tổng đài 111                                           |   |
|   | - Kho đệm cục bộ (SQLite trong ProgramData): lưu Policy gần nhất + hàng đợi Events        |   |
|   +-------------------------------------------------------------------------------------------+   |
|                                                ^                                                  |
|                                                | (5) Giao tiếp nội bộ 127.0.0.1:47800             |
|                                                v     (Đo idle, ra lệnh khóa, báo lý do chặn)      |
|   +-------------------------------------------------------------------------------------------+   |
|   | A3. Giao diện khay hệ thống Tray UI - Chạy phiên User của trẻ     [ TUẤN PHỤ TRÁCH ]      |   |
|   | - Icon khay luôn hiện (không hiện được -> Agent tự dừng, tuyệt đối không chạy ẩn)         |   |
|   | - Đồng hồ đếm ngược, cảnh báo trước 10 / 5 / 1 phút + 60 giây ân hạn lưu bài              |   |
|   | - Cửa sổ giải thích rõ khi chặn (Chặn gì? Vì sao? Ai đặt luật?) + Thực thi khóa màn hình  |   |
|   | - Nút "Xin thêm giờ", "Em nghĩ trang này bị chặn nhầm", màn hình "App ghi nhận gì về em"  |   |
|   +-------------------------------------------------------------------------------------------+   |
+===================================================================================================+
```

---

### 1.2. Ý nghĩa của L0, L1, L2, L3, L4, L5, L6 ("Luồng" là gì?)

Thay vì mỗi người ngồi code riêng 1 tháng rồi ghép lại bị lỗi, cả nhóm chia đồ án thành **6 luồng tính năng (L0 → L5)** và **1 chặng hoàn thiện (L6)**. Mỗi luồng là một đường chạy trọn vẹn từ Web → Server → Máy con:

| Ký hiệu | Tên luồng | Luồng này chạy như thế nào? (Từ đầu đến cuối) | Khi nào gọi là XONG? |
|---|---|---|---|
| **L0** | **Hello Pipeline** *(Dựng khung, thông đường ống)* | Chưa có tính năng thật. Web bấm nút Ping → gọi Server `/ping` → Agent gọi `/ping` → cả 3 cửa sổ log cùng hiện chữ `[L0]`. Huy tạo sẵn toàn bộ API trả dữ liệu mẫu để Dương và Tuấn làm song song. | Mở 3 màn hình log (Web, Server, Agent) thấy thông nhau. |
| **L1** | **Ghép đôi máy** *(Enrollment & Nhịp tim)* | Phụ huynh đăng nhập Web → Tạo hồ sơ trẻ → Bấm "Thêm máy" lấy **mã 8 ký tự** (hạn 10 phút) → Nhập mã vào Agent trên máy con → Server cấp Token + lưu Audit "cha mẹ đồng ý" → Agent gửi nhịp tim (Heartbeat) mỗi 60s → Web hiện "Máy Online". | Nhập mã trên máy con thì Web báo Online; mã quá 10 phút hoặc dùng lại bị từ chối. |
| **L2** | **Đổi luật từ xa** *(Policy Sync & Chữ ký HMAC)* | Phụ huynh chỉnh giờ giới hạn (Quota), lịch tuần 7×48, danh sách chặn trên Web → Server tăng `policy_version`, đóng dấu bảo mật **HMAC-SHA256**, ghi Audit Log → Agent ở nhịp tim kế tiếp thấy version mới → tải về, kiểm tra dấu HMAC (đúng mới nhận) → lưu vào bộ đệm. | Đổi luật trên Web, trong ≤ 60 giây máy con nhận được; thử sửa 1 ký tự trong luật thì máy con từ chối. |
| **L3** | **Máy con thực thi luật** *(Đếm giờ, Khóa máy, Chặn App & Web)* | Agent đếm giờ dùng thật (bỏ lúc máy khóa hoặc không đụng chuột/phím >5 phút, chống chỉnh lùi giờ hệ thống). Gần hết giờ hiện cảnh báo 10/5/1 phút + 60s ân hạn rồi khóa máy. Mở app cấm (kiểm cả tên + mã băm SHA-256) → tắt app. Vào web cấm → DNS Proxy `127.0.0.1:53` chặn + ép SafeSearch. Mọi lần chặn đều bật cửa sổ giải thích lý do. | Đặt quota 3 phút khóa đúng hạn; đổi tên `notepad.exe` thành `game.exe` vẫn nhận diện đúng; chặn ≥95% trong 50 tên miền test. |
| **L4** | **Báo cáo & Minh bạch** *(Events, Biểu đồ, Quyền riêng tư)* | Máy con phát sinh sự kiện (chỉ 7 trường, chỉ lưu tên miền cấp 2, không lưu URL đầy đủ) → nếu mất mạng thì cất vào SQLite cục bộ, có mạng gửi lên Server kèm `idempotency_key` chống trùng → Web vẽ biểu đồ ngày/tuần, Top 10 app/web. Trẻ xem được màn hình "Hôm nay em đã dùng gì" và Nhật ký đổi luật. Có nút xóa sạch dữ liệu & tự xóa sau 90 ngày. | Dùng máy 5 phút Web lên đúng số liệu; rút dây mạng dùng tiếp rồi cắm lại không bị nhân đôi thời gian. |
| **L5** | **Lệnh khẩn & Trẻ lên tiếng** *(WebSocket 2 chiều)* | Phụ huynh bấm "Khóa ngay" hoặc "+15 phút" trên Web → Server bắn lệnh qua ống WebSocket `/ws/agent` → Máy con thực thi trong **≤ 5 giây**. Ngược lại, trẻ bấm "Xin thêm giờ" hoặc "Bị chặn nhầm" ở khay hệ thống → Phụ huynh thấy trên Web và bấm Duyệt/Từ chối. | Bấm Khóa ngay trên điện thoại, dưới 5 giây máy con khóa; trẻ xin thêm giờ, mẹ duyệt là cộng ngay 15 phút. |
| **L6** | **Hoàn thiện, Đo đạc & Báo cáo** *(Bảo mật sâu, M1–M6, Kiểm thử)* | Bật HTTPS/TLS + ghim chứng chỉ (Cert Pinning), mã hóa AES-GCM, kiểm tra chống IDOR, viết Threat Model (STRIDE), chạy đủ 15 unit test + 5 test tích hợp, đo hiệu năng & làm Báo cáo kỹ thuật mạng (M1–M6), viết Báo cáo chính, README cài đặt 15 phút và quay Video demo 5–7 phút. | Cài thử từ đầu trên máy ảo Windows sạch trong 15 phút chạy trơn tru. |

---

## PHẦN 2. LỊCH TRÌNH CHUNG 6 TUẦN CỦA CẢ NHÓM

| Tuần | Mục tiêu trong tuần | Cột mốc kiểm tra cuối tuần |
|---|---|---|
| **Tuần 1** | Hoàn thành **L0** (2 ngày đầu) và **L1** (Ghép đôi máy + Khung DNS Proxy cơ bản) | Chốt cứng file `docs/CONTRACT.md`. Demo ghép đôi máy thành công. |
| **Tuần 2** | Hoàn thành **L2** (Cấu hình luật trên Web + Ký HMAC + Đồng bộ xuống máy con) | **MỐC 1:** Đổi luật trên Web → máy con nhận trong ≤ 60s. |
| **Tuần 3** | Hoàn thành **L3** (Đếm giờ, lịch 7×48, chống lùi giờ, chặn App SHA-256, chặn DNS + SafeSearch) | Demo khóa máy khi hết giờ, chặn app đổi tên, chặn web hiện thông báo. |
| **Tuần 4** | Hoàn thành **L4** (Gửi sự kiện, đệm offline, biểu đồ báo cáo, màn hình trẻ) và **L5** (WebSocket lệnh khẩn ≤5s, xin thêm giờ) | **MỐC 2:** Xong 100% chức năng BẮT BUỘC của đề bài. |
| **Tuần 5** | Làm **L6 - Phần kỹ thuật**: TLS Cert Pinning, AES-GCM, đo đạc M1–M6, gom đủ 15 Unit Test + 5 Integration Test | **Đóng băng code (Code Freeze)**. Không thêm tính năng mới, chỉ sửa lỗi. |
| **Tuần 6** | Làm **L6 - Phần hồ sơ**: Hoàn thiện `BaoCao.docx`, `BaoCaoKyThuatMang.pdf`, `PRIVACY.md`, `THREATMODEL.md`, quay Video, test cài máy sạch 15p | Tập vấn đáp chéo giữa 3 thành viên & Nộp bài. |

---

## PHẦN 3. VIỆC CỦA TỪNG NGƯỜI (AI LÀM GÌ XEM ĐÚNG MỤC ĐÓ)

### 3.1. CÔNG VIỆC CỦA HUY (Nhóm trưởng – Phụ trách Server, Giao thức đồng bộ & Bảo mật)

* **Vùng code sở hữu:** `server/`, `agent/sync.py`, `common/` và quản lý `docs/CONTRACT.md`.
* **Vai trò cốt lõi:** Xây dựng toàn bộ máy chủ FastAPI, cơ sở dữ liệu trên Server, cơ chế bảo mật/xác thực, và viết luôn file `agent/sync.py` (đầu nối mạng phía máy con) để đảm bảo Server và Agent nói chuyện khớp 100% không bị lệch giao thức.

#### Danh sách việc của Huy theo từng tuần:
1. **Tuần 1 (Luồng L0 & L1):**
   - [ ] **Chốt `docs/CONTRACT.md`:** Thống nhất với Dương và Tuấn các đường dẫn API, cấu trúc JSON và quy tắc khi mất mạng dài ngày (chọn *fail-open có giới hạn* hay *fail-closed*).
   - [ ] **Dựng khung Server (`server/`):** Tạo project FastAPI + SQLAlchemy + SQLite (bật chế độ WAL). Tạo endpoint `/ping` và tạo sẵn toàn bộ endpoint giả lập (mock) trả dữ liệu mẫu đúng `CONTRACT.md` ngay ngày thứ 2 để Dương và Tuấn ghép nối.
   - [ ] **Xác thực Phụ huynh (`/auth`):** Đăng ký, đăng nhập với mật khẩu băm **Argon2id** (tối thiểu 10 ký tự), khóa tạm 15 phút nếu nhập sai 5 lần, giới hạn tần suất theo IP (rate-limit), quản lý phiên bằng Cookie `HttpOnly, Secure, SameSite=Lax` (hạn 12 giờ, đăng xuất là hủy phiên trên server).
   - [ ] **Quản lý Trẻ & Ghép đôi (`/children`, `/enroll/code`, `/enroll`):** Hỗ trợ mô hình `1 phụ huynh : n trẻ : m thiết bị`. Tạo mã ghép đôi 8 ký tự có hạn 10 phút (dùng 1 lần). Khi Agent gửi mã kèm device fingerprint lên `/enroll`, trả về `device_id`, cặp `access_token` (15 phút) + `refresh_token`, khóa bí mật thiết bị, và **ghi vào bảng Audit Log** (bằng chứng phụ huynh đồng ý theo Nghị định 13/2023).
   - [ ] **Nhịp tim (`/heartbeat`) & File `agent/sync.py`:** Viết API nhận heartbeat mỗi 60 giây (trả về `policy_version` mới nhất, giờ máy chủ `server_ts`, và lệnh chờ). Viết module `agent/sync.py` để Dương gắn vào Service.

2. **Tuần 2 (Luồng L2):**
   - [ ] **Ký và Kiểm tra toàn vẹn Luật (`common/policy_sign.py`):** Viết hàm chuẩn hóa JSON (`sort_keys=True`), ký **HMAC-SHA256** và hàm kiểm tra chữ ký bằng `hmac.compare_digest` (dùng chung cho cả Server và Agent của Dương).
   - [ ] **API Chính sách (`PUT /children/{id}/policy`, `GET /policy`):** Mỗi lần phụ huynh lưu luật mới → kiểm tra hợp lệ → tăng `policy_version` lên 1 → ký HMAC → lưu DB → **ghi Nhật ký kiểm toán (Audit Log)** gồm: ai sửa, lúc nào, từ IP nào, giá trị cũ và giá trị mới.
   - [ ] **Tự động tải luật trong `agent/sync.py`:** Khi gọi `/heartbeat` thấy `policy_version` trên server lớn hơn máy con → tự động gọi `GET /policy` → kiểm tra chữ ký HMAC → nếu hợp lệ thì chuyển cho module của Dương áp dụng.

3. **Tuần 3 (Luồng L3):**
   - [ ] **Chống lỗ hổng IDOR & CSRF:** Viết hàm kiểm tra quyền sở hữu ở tầng truy vấn DB (mọi truy vấn lấy dữ liệu trẻ/thiết bị đều phải lọc `WHERE parent_id = current_parent.id`, tuyệt đối không chỉ ẩn nút trên giao diện). Bật kiểm tra CSRF token cho mọi thao tác thêm/sửa/xóa từ Web.
   - [ ] **Chính sách mặc định 6–11 tuổi:** Tạo sẵn cấu hình mẫu hợp lý cho trẻ tiểu học khi mới tạo hồ sơ.

4. **Tuần 4 (Luồng L4 & L5):**
   - [ ] **Nhận sự kiện (`/events`) & Đệm ngoại tuyến trong `sync.py`:** Kiểm tra nghiêm ngặt lược đồ chỉ gồm đúng 7 trường (`ts, device_id, child_id, type, subject, duration_sec, policy_id`) + `idempotency_key`. **Từ chối ngay** nếu `subject` chứa đường dẫn URL đầy đủ (`http://`, `/`, `?`). Nếu máy con mất mạng, `sync.py` lưu tạm vào SQLite cục bộ, khi có mạng gửi theo lô và nhờ `idempotency_key` để không bao giờ đếm trùng.
   - [ ] **Tổng hợp Báo cáo & Quyền riêng tư (`/reports`, `/child-view`, `DELETE /data`):** Viết API thống kê thời lượng theo ngày/tuần, Top 10 ứng dụng, Top 10 tên miền, số lần bị chặn. Viết tác vụ tự động xóa sự kiện quá **90 ngày** và API "Xóa toàn bộ dữ liệu của con tôi" (xóa trên Server + gửi lệnh `purge` xuống Agent).
   - [ ] **Lệnh khẩn WebSocket (`/ws/agent`, `/commands`, `/requests`):** Duy trì kết nối WebSocket với Agent để đẩy lệnh `lock`, `unlock`, `add_time` (+15 phút) xuống máy con trong **< 5 giây**. Nhận yêu cầu "Xin thêm giờ" / "Bị chặn nhầm" từ trẻ và xử lý khi phụ huynh bấm phản hồi.

5. **Tuần 5 & 6 (Luồng L6 – Bảo mật nâng cao & Báo cáo kỹ thuật):**
   - [ ] **TLS 1.2+ & Ghim chứng chỉ (Certificate Pinning):** Tạo chứng chỉ CA tự ký cho môi trường lab, cấu hình `agent/sync.py` ghim chứng chỉ của Server (từ chối kết nối nếu chứng chỉ lạ).
   - [ ] **Mã hóa dữ liệu nhạy cảm:** Dùng **AES-GCM** (khóa lấy từ biến môi trường, không hardcode) để mã hóa trường nhạy cảm trong DB; băm bí mật thiết bị; thu hồi token khi gỡ thiết bị.
   - [ ] **Viết tài liệu & Phụ lục kỹ thuật (phần của Huy):**
     - Soạn `docs/THREATMODEL.md`: Bảng phân tích **STRIDE tối thiểu 8 mối đe dọa** (bắt buộc có kịch bản *"chính trẻ là người tấn công"* và *"sản phẩm bị lạm dụng để theo dõi người lớn - stalkerware"*).
     - Viết mục **M5 (Khả năng chịu lỗi)** cho Báo cáo kỹ thuật mạng: thử nghiệm và ghi kết quả 3 kịch bản (mất mạng, server sập, agent bị kill).
     - Viết mục **M6 (Đồng bộ thời gian)**: giải thích cơ chế đối chiếu `monotonic clock` với `server_ts` mỗi nhịp tim.
     - Viết từ 6 Unit Test trở lên cho Server (test khóa tài khoản khi sai mật khẩu, test hết hạn mã ghép đôi, test chữ ký HMAC sai, test chống trùng sự kiện, test chống IDOR).
     - Duyệt PR của Dương và Tuấn, tổng duyệt toàn bộ báo cáo trước khi nộp.

---

### 3.2. CÔNG VIỆC CỦA DƯƠNG (Phụ trách Lõi Agent trên Windows, Kiểm soát Tiến trình & DNS Proxy)

* **Vùng code sở hữu:** `agent/service.py`, `agent/timekeeper.py`, `agent/appctl.py`, `agent/dnsproxy.py`, `agent/platform_win.py`.
* **Vai trò cốt lõi:** Xây dựng "bộ não" chạy ngầm trên máy Windows 10/11 của trẻ: đếm thời gian thực, khóa máy, phát hiện và đóng ứng dụng bị cấm (kể cả khi trẻ đổi tên file), chặn trang web qua DNS Proxy cục bộ và thực hiện các bài đo kiểm mạng (M1, M2, M3).

#### Danh sách việc của Dương theo từng tuần:
1. **Tuần 1 (Luồng L0 & L1 – Làm sớm phần rủi ro nhất):**
   - [ ] **Chuẩn bị Máy ảo Windows 10/11:** Tạo 2 tài khoản Windows: 1 tài khoản `Admin` (cài đặt) và 1 tài khoản chuẩn `Standard User` cho trẻ (không có quyền Administrator). Chụp Snapshot máy ảo để dễ khôi phục.
   - [ ] **Khung Windows Service (`agent/service.py`, `platform_win.py`):** Dùng `pywin32` dựng dịch vụ chạy dưới quyền `LocalSystem`. Cấu hình `Service Recovery Options` (`sc failure`) để nếu tiến trình bị kết thúc bất ngờ thì Windows tự khởi động lại. Đặt quyền thư mục cấu hình/SQLite trong `ProgramData` (ACL chỉ `SYSTEM` và `Administrators` được quyền ghi). Lưu token/khóa bí mật bằng **DPAPI**.
   - [ ] **Bản thử nghiệm DNS Proxy tối thiểu (`agent/dnsproxy.py`):** Viết sớm bộ lắng nghe UDP tại `127.0.0.1:53` (khi code có thể test ở cổng `5353`), chuyển tiếp truy vấn hợp lệ lên DNS `1.1.1.1`, và trả về `NXDOMAIN` cho 1 tên miền nằm trong danh sách chặn.

2. **Tuần 2 (Luồng L2):**
   - [ ] **Lưu đệm và Nạp Chính sách (Local Policy Cache):** Nhận dữ liệu Policy đã được `sync.py` (của Huy) xác thực chữ ký HMAC → lưu vào SQLite cục bộ trên máy con → nạp luật mới vào `timekeeper`, `appctl` và `dnsproxy` mà không cần khởi động lại dịch vụ. Khi máy khởi động không có mạng, tự động đọc bản Policy gần nhất trong cache để áp dụng.

3. **Tuần 3 (Luồng L3 – Trọng tâm của Dương):**
   - [ ] **Bộ đếm thời gian & Lịch tuần (`agent/timekeeper.py`):**
     - Kiểm tra hạn mức theo ngày (cấu hình riêng ngày thường và cuối tuần) và ma trận **lịch tuần 7×48** (mỗi ô 30 phút). Ngoài khung giờ cho phép phải khóa trong vòng 5 giây.
     - Chỉ đếm **thời gian sử dụng thực**: không cộng giờ khi màn hình đang khóa hoặc khi trẻ không thao tác chuột/phím quá **5 phút** (nhận trạng thái idle từ Tray UI của Tuấn qua cổng nội bộ `127.0.0.1:47800`). Sai số ≤ ±30 giây/giờ.
     - Phát tín hiệu cảnh báo trước **10 phút, 5 phút, 1 phút** và cho **60 giây ân hạn** để trẻ lưu bài trước khi khóa.
     - **Chống chỉnh đồng hồ hệ thống:** Đếm thời lượng bằng đồng hồ đơn điệu `time.monotonic()`. Nếu phát hiện trẻ chỉnh lùi giờ Windows (so sánh độ lệch giữa `time.time()` với `time.monotonic()` hoặc lệch với `server_ts`), không cho tăng thêm quota và phát sự kiện cảnh báo.
   - [ ] **Kiểm soát Ứng dụng (`agent/appctl.py`):**
     - Dùng `psutil` quét tiến trình định kỳ, đối chiếu cả **tên tiến trình** lẫn **mã băm SHA-256** của file `.exe` (có cache mã băm theo đường dẫn + thời gian sửa file để không tốn CPU). Nhờ vậy trẻ đổi tên `notepad.exe` thành `game.exe` vẫn nhận diện đúng.
     - Khi chặn: kết thúc tiến trình và gửi thông tin sang Tray UI (của Tuấn) để hiện cửa sổ giải thích lý do + ai đặt luật. **Tuyệt đối không** đụng vào các tiến trình hệ thống của Windows (`explorer.exe`, `svchost.exe`, `winlogon.exe`...).
   - [ ] **Hoàn thiện DNS Proxy (`agent/dnsproxy.py`):**
     - Hỗ trợ chặn tên miền gốc và **toàn bộ tên miền con (subdomain)** theo thứ tự ưu tiên: `Miễn chặn (Exempt) > Cho phép (Allowed) > Chặn riêng (Blocked) > Nhóm danh mục (6 nhóm từ file categories.csv)`.
     - **Danh sách miễn chặn vĩnh viễn (NT6):** Cổng thông tin trường học, Tổng đài quốc gia bảo vệ trẻ em `111`, dịch vụ khẩn cấp.
     - **Cưỡng chế SafeSearch:** Ánh xạ DNS của công cụ tìm kiếm (ví dụ `www.google.com`, `bing.com`) sang địa chỉ SafeSearch (`forcesafesearch.google.com`, `strict.bing.com`), kiểm chứng được bằng lệnh `nslookup`.
     - *(Mức NÊN CÓ để lấy điểm giỏi)*: Chặn danh sách điểm cuối DNS-over-HTTPS (DoH) phổ biến và trả `NXDOMAIN` cho tên miền canary; khóa hoặc tự động khôi phục thiết lập DNS card mạng nếu trẻ đổi thủ công sang `8.8.8.8`.

4. **Tuần 4 (Luồng L4 & L5):**
   - [ ] **Phát sinh Sự kiện chuẩn 7 trường:** Mỗi khi mở/đóng app, truy vấn/chặn tên miền, cảnh báo giờ, khóa máy... tạo bản ghi đúng 7 trường (`ts, device_id, child_id, type, subject, duration_sec, policy_id`). Cắt gọn tên miền về **tên miền cấp 2** (ví dụ `sub.example.com` → `example.com`) trước khi đẩy sang `sync.py`.
   - [ ] **Thực thi Lệnh khẩn (< 5 giây):** Nhận lệnh `lock`, `unlock`, `add_time`, `purge` từ `sync.py` và áp dụng tức thì vào `timekeeper` / khóa màn hình. Đảm bảo việc khóa máy không bao giờ chặn tính năng gọi khẩn cấp của hệ điều hành.
   - [ ] **Kiểm tra điều kiện minh bạch (NT1):** Phối hợp với Tuấn: nếu Service phát hiện Tray UI không thể hiển thị biểu tượng ở khay hệ thống (khi có phiên người dùng đang đăng nhập), Agent phải tự dừng và ghi log, tuyệt đối không hoạt động ngầm kiểu phần mềm gián điệp.

5. **Tuần 5 & 6 (Luồng L6 – Báo cáo kỹ thuật mạng M1, M2, M3):**
   - [ ] **M1 (Sơ đồ luồng gói tin + Wireshark):** Vẽ đường đi gói tin khi mở trang bị chặn (`Trình duyệt → Stub Resolver → DNS Proxy 127.0.0.1:53 → Tra cứu → Phản hồi`) và chụp ảnh màn hình **Wireshark** thực tế minh họa.
   - [ ] **M2 (Bảng so sánh 4 phương án chặn):** Lập bảng so sánh `File hosts`, `DNS Proxy cục bộ`, `HTTP(S) Proxy`, `Bộ lọc WFP` theo 5 tiêu chí (độ chính xác, chặn HTTPS, chi phí làm, khả năng bị vượt, hiệu năng) và giải thích vì sao chọn DNS Proxy.
   - [ ] **M3 (Phân tích & Thử nghiệm ≥ 7 đường vòng - Bypass):** Trực tiếp thử nghiệm trên máy ảo Windows tối thiểu 7 cách vượt rào: *(1) Đổi DNS thủ công sang 8.8.8.8, (2) Bật DoH trên trình duyệt, (3) DoT, (4) Dùng VPN/Proxy, (5) Truy cập trực tiếp bằng IP, (6) Vào Safe Mode, (7) Boot từ USB / Tài khoản Windows khác / Kill tiến trình*. Ghi rõ kết quả thực tế, cách đối phó đã làm hoặc lý do chấp nhận giới hạn kỹ thuật.
   - [ ] Viết tối thiểu 5 Unit Test cho `timekeeper`, `appctl` và `dnsproxy`.

---

### 3.3. CÔNG VIỆC CỦA TUẤN (Phụ trách Giao diện Web, Giao diện Trẻ Tray UI, Dữ liệu & Kiểm thử)

* **Vùng code sở hữu:** `dashboard/`, `agent/tray/`, `data/`, `tests/`, `docs/`.
* **Vai trò cốt lõi:** Xây dựng toàn bộ phần nhìn thấy được của sản phẩm (Web Dashboard cho bố mẹ trên điện thoại/máy tính, المàn hình minh bạch cho trẻ, và ứng dụng Tray UI ở góc màn hình máy con), chuẩn bị bộ dữ liệu tên miền an toàn, viết kịch bản kiểm thử tích hợp và tổng hợp Báo cáo + Video demo.

#### Danh sách việc của Tuấn theo từng tuần:
1. **Tuần 1 (Luồng L0 & L1):**
   - [ ] **Khởi tạo cấu trúc giao diện (`dashboard/`, `agent/tray/`):** Dùng HTML/CSS/JS gọn nhẹ (hoặc Jinja2 + HTMX), tải sẵn thư viện vẽ biểu đồ `Chart.js` lưu thành file nội bộ trong thư mục `dashboard/` (**không dùng link CDN bên thứ ba** để tuân thủ quy định không gửi dữ liệu ra ngoài). Thiết kế giao diện hiển thị tốt trên màn hình điện thoại.
   - [ ] **Trang Đăng nhập & Ghép đôi trên Web:** Giao diện đăng ký/đăng nhập, thêm hồ sơ trẻ, nút **"Thêm thiết bị"** hiển thị mã ghép đôi 8 ký tự kèm đồng hồ đếm ngược 10 phút, và bảng danh sách thiết bị báo trạng thái `Online / Offline`.
   - [ ] **Khung Tray UI trên máy trẻ (`agent/tray/`):** Dùng `pystray` + `tkinter` hiển thị biểu tượng ở khay hệ thống Windows ngay khi khởi động kèm thông báo thân thiện: *"Ứng dụng đồng hành OGK đang chạy để hỗ trợ em quản lý thời gian"*.

2. **Tuần 2 (Luồng L2):**
   - [ ] **Trang Cấu hình Luật trên Web:**
     - Ô chỉnh hạn mức thời gian (Quota) cho ngày thường và cuối tuần.
     - **Lưới lịch tuần 7×48 ô** (7 ngày × 48 khung 30 phút): hỗ trợ bấm và kéo chuột (hoặc vuốt trên điện thoại) để tô chọn giờ được phép dùng / giờ khóa, xuất ra mảng `7×48` gồm số `0/1` gửi lên API của Huy.
     - Giao diện thêm/xóa ứng dụng chặn, tên miền chặn/cho phép, chọn chặn theo 6 nhóm danh mục và nút bật/tắt **SafeSearch**.
   - [ ] **Trang Nhật ký Kiểm toán (Audit Log):** Hiển thị bảng lịch sử thay đổi luật (Ai đổi, lúc nào, IP, giá trị cũ → mới) cho cả phụ huynh và trẻ cùng xem được (Nguyên tắc NT5).
   - [ ] **Chuẩn bị Bộ dữ liệu Tên miền (`data/`) *(Làm xong trước Tuần 3 để Dương dùng)*:**
     - Tạo file `data/categories.csv` gồm **tối thiểu 200 tên miền** chia vào 6 nhóm: *Giáo dục, Giải trí, Mạng xã hội, Trò chơi, Không phù hợp lứa tuổi (dùng tên miền giả lập `.test` hoặc `.example`), Chưa phân loại*.
     - Tạo file `data/test_domains.csv` gồm **50 tên miền kiểm thử an toàn** (20 miền giáo dục Việt Nam để kiểm tra không chặn nhầm, 10 giải trí thiếu nhi, 8 mạng xã hội, 7 game, 5 điểm cuối DoH, 10 miền mô phỏng cần chặn dạng `blocked-01.example.test`). **TUYỆT ĐỐI KHÔNG dùng bất kỳ tên miền người lớn thật nào (vi phạm bị trừ 10 điểm).**

3. **Tuần 3 (Luồng L3):**
   - [ ] **Hoàn thiện Tray UI & Cầu nối phiên người dùng (`agent/tray/`):**
     - Vì Windows Service của Dương chạy ở `Session 0` không thể trực tiếp hiện hộp thoại hay khóa màn hình của trẻ, Tray UI của Tuấn (chạy ở phiên của trẻ) sẽ giao tiếp với Service qua `http://127.0.0.1:47800`:
       1. Đo thời gian không動 chuột/phím (`GetLastInputInfo`) gửi cho Service để tính idle > 5 phút.
       2. Hiện đồng hồ thời gian còn lại và bật thông báo cảnh báo khi còn **10 phút, 5 phút, 1 phút** + đếm ngược **60 giây ân hạn** để trẻ lưu bài, sau đó gọi `LockWorkStation()` khóa màn hình.
       3. Khi Dương chặn App hoặc Web, bật **Cửa sổ giải thích rõ ràng**: tên ứng dụng/trang web bị chặn, lý do chặn, và **ai là người đặt luật đó** (Nguyên tắc NT4 - không im lặng, không giả lỗi mạng).
     - Làm màn hình **"Ứng dụng này ghi nhận gì về em"** ngay trên Tray UI, viết bằng ngôn ngữ dễ hiểu cho học sinh tiểu học (lớp 1–5).
   - [ ] **Script kiểm thử DNS tự động (`tests/check_domains.py`):** Chạy kiểm tra tự động bộ 50 tên miền qua DNS Proxy của Dương để chứng minh chặn ≥ 95% miền cần chặn và 0% chặn nhầm trên 20 miền giáo dục.

4. **Tuần 4 (Luồng L4 & L5):**
   - [ ] **Trang Báo cáo Phụ huynh & Màn hình của Trẻ:**
     - Vẽ biểu đồ cột/đường thời gian sử dụng theo ngày và tuần, bảng Top 10 ứng dụng, Top 10 tên miền, tổng số lần bị chặn.
     - Làm màn hình **"Hôm nay em đã dùng gì"** (`/child-view`) cho trẻ xem cùng bộ dữ liệu đó với giao diện thân thiện, có hình minh họa.
     - Làm nút **"Xóa toàn bộ dữ liệu của con tôi"** (có hộp thoại xác nhận 2 bước).
   - [ ] **Tương tác 2 chiều (Lệnh khẩn & Trẻ gửi yêu cầu):**
     - Trên Web Phụ huynh: Thêm cụm nút **"Khóa ngay"**, **"Mở khóa"**, **"+15 phút"** và danh sách các yêu cầu của trẻ kèm nút **Đồng ý / Từ chối** (có ô nhập lời nhắn phản hồi).
     - Trên Tray UI của trẻ: Làm nút **"Xin thêm giờ"** và **"Em nghĩ trang này bị chặn nhầm"** để trẻ gửi lý do lên cho bố mẹ (Nguyên tắc NT3).
   - [ ] **Soạn `docs/PRIVACY.md`:** Lập bảng đối chiếu từng trường dữ liệu ↔ mục đích thu thập ↔ thời hạn lưu (90 ngày) ↔ ai được xem; kèm 1 phiên bản viết riêng cho trẻ em đọc.

5. **Tuần 5 & 6 (Luồng L6 – Đo hiệu năng M4, Kiểm thử, Báo cáo & Video):**
   - [ ] **M4 (Đo hiệu năng hệ thống cho Báo cáo kỹ thuật mạng):** Viết script đo và lập bảng (mỗi phép đo **tối thiểu 30 mẫu**):
     - Mức chiếm dụng CPU và RAM của Agent lúc rảnh và lúc cao điểm.
     - Độ trễ phân giải DNS (`p50`, `p95`) khi có Agent và không có Agent.
     - Độ trễ từ lúc bấm đổi luật / bấm khóa trên Dashboard đến khi máy trẻ thực thi.
   - [ ] **Bộ Kiểm thử Tự động (`tests/`):** Cùng Huy và Dương gom đủ **tối thiểu 15 Unit Test** và viết **5 kịch bản kiểm thử tích hợp (Integration Tests)**: *(1) Ghép đôi & nhận luật, (2) Lệnh khóa khẩn ≤5s, (3) Hết quota 3 phút tự khóa, (4) Mất mạng đệm sự kiện & đồng bộ không trùng, (5) Sửa 1 ký tự luật bị HMAC từ chối*. Chạy `pytest -v` và chụp ảnh kết quả đưa vào báo cáo.
   - [ ] **Đóng gói Hồ sơ nộp & Quay Video:**
     - Tổng hợp `docs/BaoCao.docx` (20–30 trang, có bảng phân công và tự đánh giá % đóng góp) và xuất `docs/BaoCaoKyThuatMang.pdf` (ghép đủ M1–M6 của Dương, Huy, Tuấn).
     - Viết `README.md` hướng dẫn cài đặt từng bước trong **15 phút** trên máy sạch (kèm tài khoản demo), và tự tay cài thử trên máy ảo sạch để kiểm chứng.
     - Quay và dựng `/demo/video.mp4` (dài **5–7 phút**, có thuyết minh hoặc phụ đề tiếng Việt) trình diễn đầy đủ các tính năng.

---

## PHẦN 4. QUY TRÌNH VIBE CODE & PHỐI HỢP ĐỂ AI CŨNG HIỂU BÀI

### 4.1. Mẫu câu lệnh (Prompt) khi dùng AI
Mỗi khi nhờ AI viết một chức năng, hãy copy mẫu sau để AI không viết sai kiến trúc hoặc phạm luật cấm của đồ án:

```text
Hãy đọc file AGENTS.md và docs/CONTRACT.md.
Tôi đang làm phần việc của [Huy / Dương / Tuấn] ở luồng [L0 / L1 / L2 / L3 / L4 / L5].
Nhiệm vụ cần viết: [Mô tả rõ file cần tạo/sửa và chức năng].
Ràng buộc bắt buộc:
1. Giữ đúng tên đường dẫn API và tên trường JSON trong docs/CONTRACT.md.
2. Ghi log bằng thư viện logging theo mẫu: [L<số>][agent|server|web] nội dung.
3. Tuân thủ nguyên tắc tối thiểu dữ liệu (chỉ 7 trường sự kiện, chỉ lưu tên miền cấp 2, không lưu URL đầy đủ).
4. Viết kèm ít nhất 1 unit test dùng pytest và giải thích ngắn gọn luồng chạy của đoạn code bằng tiếng Việt để tôi bảo vệ khi vấn đáp.
```
*Sau mỗi lần dùng AI, thành viên đó ghi 1 dòng vào file `docs/AI_USAGE.md` (Ngày, Người dùng, Công cụ AI, Phần việc, Cách đã kiểm tra lại).*

### 4.2. Quy ước Log thống nhất để nhìn thấy Pipeline chạy
Khi chạy thử nghiệm, cả nhóm mở 3 cửa sổ Terminal (Server, Agent, Web/Test). Mọi dòng log chính đều in theo định dạng:
* `[L1][server] Device dev_01 enrolled for child ch_01, audit recorded`
* `[L2][agent ] Heartbeat detected policy v5 > local v4, downloading...`
* `[L2][agent ] Policy v5 HMAC verified OK, applied to timekeeper & dnsproxy`
* `[L3][agent ] Blocked domain example-game.test by rule category:games`
* `[L5][server] Pushed urgent command LOCK to dev_01 via WebSocket in 0.12s`

### 4.3. Cách đảm bảo cả 3 người đều trả lời tốt khi Vấn đáp cá nhân
Giảng viên sẽ hỏi bất kỳ ai về bất kỳ phần nào trong hệ thống. Vì vậy:
1. **Demo chéo cuối mỗi tuần (20 phút):** Khi xong một luồng, người **ít code luồng đó nhất** sẽ là người bấm máy demo và giải thích lại cho 2 người kia nghe.
2. **Không merge code "hộp đen":** Ai dùng AI sinh code mà bản thân chưa giải thích được hàm đó hoạt động ra sao thì chưa được gộp (merge) vào nhánh chính.
3. **6 câu hỏi vấn đáp cả 3 người đều phải thuộc lòng trước ngày nộp:**
   - **Câu 1:** Hãy vẽ và kể lại quá trình từ lúc mẹ đổi giờ chơi trên Web đến khi máy con khóa màn hình? *(Đáp: PUT /policy → tăng version + ký HMAC + ghi Audit → Heartbeat 60s phát hiện version mới → GET /policy → kiểm HMAC → Timekeeper đếm bằng `monotonic` → cảnh báo 10/5/1p + 60s ân hạn → Tray UI gọi `LockWorkStation`)*.
   - **Câu 2:** Làm sao lệnh "Khóa ngay" chỉ mất dưới 5 giây trong khi Heartbeat tới 60 giây mới gọi 1 lần? *(Đáp: Nhờ đường ống WebSocket `/ws/agent` luôn mở song song với Heartbeat)*.
   - **Câu 3:** Nếu trẻ tắt mạng Wi-Fi hoặc rút dây mạng thì chuyện gì xảy ra? Khi có mạng lại có bị tính gấp đôi thời gian không? *(Đáp: Agent dùng bản Policy lưu trong SQLite cache để tiếp tục đếm giờ và chặn; các sự kiện được xếp vào hàng đợi SQLite cục bộ, khi có mạng gửi lên kèm `idempotency_key` nên Server chống trùng tuyệt đối)*.
   - **Câu 4:** Nếu trẻ chỉnh lùi đồng hồ Windows về 3 tiếng trước để chơi tiếp thì hệ thống xử lý thế nào? *(Đáp: Bộ đếm dùng `time.monotonic()` chỉ tăng chứ không phụ thuộc giờ hệ thống; đồng thời so sánh độ lệch với giờ thực và `server_ts` để phát hiện hành vi chỉnh giờ)*.
   - **Câu 5:** Nếu trẻ đổi tên file `game.exe` thành `word.exe` hoặc đổi DNS sang `8.8.8.8` thì sao? *(Đáp: App Controller kiểm tra mã băm SHA-256 của file thực thi nên đổi tên vẫn bị chặn; DNS được đặt ở tầng cấu hình mạng yêu cầu quyền Admin mà tài khoản Standard User của trẻ không sửa được, kèm phân tích rõ giới hạn trong phụ lục M3)*.
   - **Câu 6:** Điểm gì chứng minh đây là "công cụ đồng hành" chứ không phải phần mềm gián điệp (stalkerware)? *(Đáp: 6 nguyên tắc NT1–NT6: Icon luôn hiện, không hiện được thì tự dừng; chỉ thu thập tên app và tên miền cấp 2, không chụp màn hình/keylog/đọc tin nhắn; khi chặn luôn giải thích lý do và ai đặt luật; trẻ xem được cùng báo cáo và nhật ký thay đổi của bố mẹ; có nút Xin thêm giờ và miễn chặn tổng đài 111)*.

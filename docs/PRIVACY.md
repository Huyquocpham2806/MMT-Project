# CHÍNH SÁCH QUYỀN RIÊNG TƯ & MINH BẠCH DỮ LIỆU (PRIVACY)

> Tuân thủ định hướng **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân của trẻ em và **6 nguyên tắc minh bạch (NT1–NT6)** của đồ án OGK: *"Công cụ đồng hành — Không phải phần mềm theo dõi lén"*.

---

## PHẦN A. BẢNG ĐỐI CHIẾU DỮ LIỆU THU THẬP (DÀNH CHO PHỤ HUYNH & HỘI ĐỒNG ĐÁNH GIÁ)

### 1. Nguyên tắc tối thiểu dữ liệu (Data Minimization)
OGK chỉ thu thập vừa đủ dữ liệu để tính thời gian sử dụng và thực thi quy tắc an toàn do phụ huynh thống nhất cùng trẻ. **Tuyệt đối KHÔNG thu thập:**
* Đường dẫn URL đầy đủ, tham số tìm kiếm (`?q=...`), lịch sử duyệt web chi tiết.
* Tiêu đề cửa sổ (ví dụ tên tài liệu Word hay tên video đang mở).
* Tổ hợp phím gõ (keylogger), ảnh chụp màn hình, webcam, micro.
* Nội dung tin nhắn, email, tập tin cá nhân.

### 2. Bảng chi tiết từng trường dữ liệu

| Dữ liệu / Trường | Mục đích thu thập | Thời hạn lưu trữ | Ai được xem? |
|---|---|---|---|
| **Email & Tên hiển thị phụ huynh** | Đăng nhập, khôi phục/quản lý hồ sơ gia đình, xác thực quyền sở hữu. | Đến khi tài khoản bị xóa. | Chỉ chính phụ huynh đó (mật khẩu băm Argon2id, không ai đọc được). |
| **Tên hiển thị & Nhóm tuổi trẻ (`6-11`)** | Hiển thị hồ sơ trên Dashboard và áp dụng bộ luật mặc định phù hợp lứa tuổi tiểu học. | Đến khi phụ huynh xóa hồ sơ / dữ liệu. | Phụ huynh sở hữu hồ sơ & màn hình của chính trẻ. |
| **Mã định danh thiết bị (`device_id`, `hostname`, `fingerprint`)** | Liên kết máy tính Windows với đúng hồ sơ trẻ sau khi phụ huynh nhập mã ghép đôi 8 ký tự (bằng chứng đồng thuận). | Đến khi gỡ thiết bị (`DELETE /devices/{id}`). | Phụ huynh sở hữu thiết bị. |
| **Sự kiện 7 trường (`ts, device_id, child_id, type, subject, duration_sec, policy_id`)** | Vẽ biểu đồ thời gian dùng máy theo ngày/tuần, thống kê Top 10 ứng dụng/tên miền và số lần bị chặn. | **Tự động xóa sau 90 ngày** (`purge_expired_events`). | **Cả phụ huynh và trẻ** xem cùng 1 bộ số liệu (`/reports` & `/child-view/{id}/today`). |
| **Tên miền cấp 2 trong `subject`** *(vd: `wikipedia.org`)* | Thống kê nhóm web đã truy cập mà không lộ bài viết/URL cụ thể. | **90 ngày** (hoặc xóa ngay khi phụ huynh bấm Xóa). | Phụ huynh & chính trẻ. |
| **Nhật ký kiểm toán (`audit_log`: ai sửa, lúc nào, IP, cũ → mới)** | Đảm bảo minh bạch 2 chiều (**NT5**): trẻ biết ai đã thay đổi giờ chơi hoặc danh sách chặn; lưu bằng chứng phụ huynh đồng ý khi ghép đôi. | Lưu kèm hồ sơ cho đến khi xóa hồ sơ trẻ. | **Cả phụ huynh và trẻ** (`/children/{id}/audit` & `/child-view/{id}/audit`). |
| **Yêu cầu của trẻ (`more_time`, `unblock`, ghi chú)** | Kênh để trẻ lên tiếng xin thêm giờ hoặc báo trang giáo dục bị chặn nhầm (**NT3**). | Xóa cùng thao tác `DELETE /children/{id}/data`. | Phụ huynh của trẻ & chính trẻ. |

### 3. Quyền kiểm soát & xóa sạch dữ liệu
* **Không bên thứ ba:** Toàn bộ dữ liệu chỉ lưu cục bộ trên máy trẻ (SQLite cache) và máy chủ OGK (`ogk_server.db`), tuyệt đối không gửi sang dịch vụ phân tích hay quảng cáo bên ngoài.
* **Quyền xóa tức thì:** Phụ huynh có thể gọi nút **"Xóa toàn bộ dữ liệu của con tôi"** (`DELETE /children/{id}/data`) để xóa sạch sự kiện & yêu cầu trên Server, đồng thời Server đẩy lệnh `purge` qua WebSocket xóa luôn hàng đợi sự kiện cục bộ trên máy trẻ.
* **Miễn chặn khẩn cấp (NT6):** Cổng thông tin trường học, **Tổng đài Quốc gia Bảo vệ Trẻ em 111** (`111.gov.vn`), và các dịch vụ khẩn cấp của hệ điều hành luôn được miễn chặn vĩnh viễn.

---

## PHẦN B. BẢN GIẢI THÍCH DÀNH RIÊNG CHO TRẺ EM (6–11 TUỔI)

> **Chào em! Đây là những điều ứng dụng OGK làm trên máy tính của em:**
>
> 1. **App luôn xuất hiện rõ ràng:** Em sẽ luôn thấy biểu tượng OGK nhỏ ở góc màn hình. App **không bao giờ trốn hay chạy lén**.
> 2. **App chỉ ghi nhận những gì?**
>    * Em mở chương trình nào (ví dụ: `wordpad.exe`, `chrome.exe`) và dùng trong **bao nhiêu phút**.
>    * Tên trang web chính (ví dụ: `wikipedia.org`), **KHÔNG** ghi lại em đang đọc bài nào hay gõ chữ gì.
> 3. **App KHÔNG BAO GIỜ xem trộm:** App không chụp ảnh màn hình, không đọc tin nhắn, không ghi lại phím em bấm.
> 4. **Mọi quy tắc đều rõ ràng:** Khi một trang web hoặc trò chơi bị khóa, màn hình sẽ hiện rõ **vì sao bị khóa** và **ai (Bố/Mẹ) đã đặt luật này**. Em có thể bấm **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** để nhắn cho Bố Mẹ.
> 5. **Em và Bố Mẹ xem cùng một bảng tin:** Em có thể mở mục **"Hôm nay em đã dùng gì"** và **"Nhật ký đổi luật"** để xem y hệt những gì Bố Mẹ đang xem. Sau **90 ngày**, lịch sử cũ sẽ tự động được xóa đi!

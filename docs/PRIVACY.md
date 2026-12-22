# CHÍNH SÁCH QUYỀN RIÊNG TƯ & MINH BẠCH DỮ LIỆU (PRIVACY)

> Tuân thủ định hướng **Nghị định 13/2023/NĐ-CP** về bảo vệ dữ liệu cá nhân của trẻ em và **6 nguyên tắc minh bạch (NT1–NT6)** của đồ án OGK: *"Công cụ đồng hành — Không phải phần mềm theo dõi lén"*. Biểu tượng luôn hiện; thư viện biểu đồ phục vụ nội bộ từ máy chủ OGK, không dùng CDN hay dịch vụ bên thứ ba.

---

## PHẦN A. BẢNG ĐỐI CHIẾU DỮ LIỆU THU THẬP (DÀNH CHO PHỤ HUYNH & HỘI ĐỒNG ĐÁNH GIÁ)

### 1. Nguyên tắc tối thiểu dữ liệu (Data Minimization)
OGK chỉ thu thập vừa đủ dữ liệu để tính thời gian sử dụng và thực thi quy tắc an toàn do phụ huynh thống nhất cùng trẻ. **Tuyệt đối KHÔNG thu thập:**
* Đường dẫn URL đầy đủ, đường dẫn con, tham số tìm kiếm (`?q=...`), lịch sử duyệt web chi tiết.
* Tiêu đề cửa sổ (ví dụ tên tài liệu Word hay tên video đang mở).
* Tổ hợp phím gõ (keylogger), ảnh chụp màn hình, webcam, micro.
* Nội dung tin nhắn, email, tập tin cá nhân.
* Không lưu dữ liệu báo cáo hoặc token xác thực vào `localStorage` hay URL query string.

### 2. Bảng chi tiết 7 trường sự kiện (`events`)

| Trường | Nội dung và mục đích | Thời hạn lưu trữ | Ai được xem? |
|---|---|---|---|
| `ts` | Thời điểm UTC ISO-8601, xếp sự kiện theo thời gian | **Tối đa 90 ngày** (`purge_expired_events`) | Phụ huynh sở hữu hồ sơ, chính trẻ (`/child-view/{id}/today`) |
| `device_id` | Gắn sự kiện với máy đã ghép đôi | **Tối đa 90 ngày** cho bản ghi sự kiện | Như trên; giao diện báo cáo chỉ hiển thị số liệu tổng hợp |
| `child_id` | Gắn số liệu với đúng trẻ và kiểm tra quyền sở hữu (chống IDOR) | **Tối đa 90 ngày** cho bản ghi sự kiện | Như trên |
| `type` | Một trong 9 loại sự kiện đã chốt (`app_start`, `app_stop`, `domain_query`, `blocked_app`, `blocked_domain`, `quota_warning`, `locked`, `unlock_request`, `override_granted`) | **Tối đa 90 ngày** | Như trên |
| `subject` | Tên ứng dụng (`notepad.exe`) hoặc tên miền cấp 2 đã chuẩn hóa (`wikipedia.org`); Server từ chối HTTP 422 nếu chứa URL đầy đủ | **Tối đa 90 ngày** | Như trên |
| `duration_sec` | Số giây sử dụng, tổng hợp biểu đồ và Top 10 (không suy diễn thời gian web từ số lượt DNS query) | **Tối đa 90 ngày** | Như trên |
| `policy_id` | Liên hệ sự kiện với bộ luật đã áp dụng | **Tối đa 90 ngày** | Như trên |

*Lưu ý kỹ thuật:* `idempotency_key` là metadata chống gửi trùng khi đồng bộ offline theo `CONTRACT.md`, không hiển thị trên báo cáo và bị xóa cùng bản ghi sự kiện. Server từ chối mọi trường dư thừa ngoài schema (`extra="forbid"`).

### 3. Các dữ liệu khác (Tài khoản, Thiết bị, Audit, Yêu cầu)

| Dữ liệu | Mục đích thu thập | Thời hạn lưu trữ | Ai được xem? |
|---|---|---|---|
| **Email & Tên hiển thị phụ huynh** | Đăng nhập, quản lý hồ sơ gia đình, xác thực quyền sở hữu. | Đến khi tài khoản bị xóa. | Chỉ chính phụ huynh đó (mật khẩu băm Argon2id, không ai đọc được). |
| **Tên hiển thị & Nhóm tuổi trẻ (`6-11`)** | Hiển thị hồ sơ trên Dashboard và áp dụng bộ luật mặc định phù hợp lứa tuổi tiểu học. | Đến khi phụ huynh xóa hồ sơ / dữ liệu. | Phụ huynh sở hữu hồ sơ & màn hình của chính trẻ. |
| **Mã định danh thiết bị (`device_id`, `hostname`, `fingerprint`)** | Liên kết máy tính Windows với đúng hồ sơ trẻ sau khi phụ huynh nhập mã ghép đôi 8 ký tự (bằng chứng đồng thuận). | Đến khi gỡ thiết bị (`DELETE /devices/{id}`). | Phụ huynh sở hữu thiết bị. |
| **Nhật ký kiểm toán (`audit_log`: ai sửa, lúc nào, IP, cũ → mới)** | Đảm bảo minh bạch 2 chiều (**NT5**): trẻ biết ai đã thay đổi giờ chơi hoặc danh sách chặn; lưu bằng chứng phụ huynh đồng ý khi ghép đôi. | Lưu kèm hồ sơ cho đến khi xóa hồ sơ trẻ. | **Cả phụ huynh và trẻ** (`/children/{id}/audit` & `/child-view/{id}/audit`). |
| **Yêu cầu của trẻ (`more_time`, `unblock`, ghi chú)** | Kênh để trẻ lên tiếng xin thêm giờ hoặc báo trang giáo dục bị chặn nhầm (**NT3**). Không yêu cầu trẻ nhập mật khẩu, thông tin riêng tư hay URL đầy đủ. | Xóa cùng thao tác `DELETE /children/{id}/data`. | Phụ huynh của trẻ & chính trẻ. |

*Token & khóa mật mã* là dữ liệu xác thực (lưu DPAPI User-scope trên Windows, AES-GCM trên Server, hoặc bộ nhớ JS tạm), tuyệt đối không ghi vào log, URL query hay `localStorage`.

### 4. Quyền kiểm soát, tách phiên & xóa sạch dữ liệu
* **Không bên thứ ba:** Toàn bộ dữ liệu chỉ lưu cục bộ trên máy trẻ (SQLite cache) và máy chủ OGK (`ogk_server.db`), tuyệt đối không gửi sang dịch vụ phân tích hay quảng cáo bên ngoài.
* **Tách quyền màn hình trẻ (F-13):** `/child-view/{id}/today` và `/child-view/{id}/audit` xác thực riêng bằng token chỉ-đọc (`typ="child_view"` hoặc token thiết bị) qua `Authorization: Bearer` với `credentials: 'omit'`, tách biệt hoàn toàn khỏi cookie phiên quản trị của phụ huynh.
* **Quyền xóa tức thì (xác nhận 2 bước):** Trên Dashboard, nút **"Xóa toàn bộ dữ liệu của con tôi"** yêu cầu xác nhận hai bước (đồng ý xóa hồ sơ đang chọn + nhập đúng `XÓA`) trước khi gọi `DELETE /children/{id}/data` để xóa sạch sự kiện & yêu cầu trên Server, đồng thời đẩy lệnh `purge` qua WebSocket xóa hàng đợi sự kiện cục bộ trên máy trẻ.
* **Miễn chặn khẩn cấp (NT6):** Cổng thông tin trường học, **Tổng đài Quốc gia Bảo vệ Trẻ em 111** (`111.gov.vn`), và các dịch vụ khẩn cấp của hệ điều hành luôn được miễn chặn vĩnh viễn.

---

## PHẦN B. BẢN GIẢI THÍCH DÀNH RIÊNG CHO TRẺ EM (6–11 TUỔI)

> **Chào em! Đây là những điều ứng dụng OGK làm trên máy tính của em:**
>
> 1. **App luôn xuất hiện rõ ràng:** Em sẽ luôn thấy biểu tượng OGK nhỏ ở góc màn hình. App **không bao giờ trốn hay chạy lén**.
> 2. **App chỉ ghi nhận những gì?**
>    * Em mở chương trình nào (ví dụ: `wordpad.exe`, `chrome.exe`) và dùng trong **bao nhiêu phút**.
>    * Tên trang web chính (ví dụ: `wikipedia.org`), **KHÔNG** ghi lại em đang đọc bài nào hay gõ chữ gì.
> 3. **App KHÔNG BAO GIỜ xem trộm:** App không chụp ảnh màn hình, không đọc tin nhắn, bài làm hay các phím em bấm.
> 4. **Mọi quy tắc đều rõ ràng:** Khi một trang web hoặc trò chơi bị khóa, màn hình sẽ hiện rõ **vì sao bị khóa** và **ai (Bố/Mẹ) đã đặt luật này**. Em có thể bấm **"Xin thêm giờ"** hoặc **"Em nghĩ trang này bị chặn nhầm"** để nhắn ngắn cho Bố Mẹ (không ghi mật khẩu hay chuyện riêng tư).
> 5. **Em và Bố Mẹ xem cùng một bảng tin:** Em có thể mở mục **"Hôm nay em đã dùng gì"** và **"Nhật ký đổi luật"** để xem y hệt những gì Bố Mẹ đang xem. Sau **90 ngày**, lịch sử cũ sẽ tự động được xóa đi, và Bố Mẹ cũng có thể xóa sớm hơn bất kỳ lúc nào. Cổng trường, tổng đài 111 và dịch vụ khẩn cấp luôn luôn được mở cho em!

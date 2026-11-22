# Bàn giao L2 — Tuấn

## Sử dụng

Phục vụ `dashboard/` từ cùng origin với server OGK. Từ trang Gia đình, mở **Cấu hình luật và xem nhật ký thay đổi**, chọn trẻ, điền bản nháp, rồi lưu. Lịch bắt đầu thứ hai, mỗi hàng 48 ô, `1` được dùng và `0` khóa. Chỉnh danh sách bằng cách thêm/xóa dòng. Mỗi ứng dụng cần tên `.exe`, SHA-256 và lý do.

Trẻ mở `policy.html?view=child&child_id=<id đã ghép>` trong phiên đã được server xác thực ghép đôi. Trang chỉ đọc nhật ký qua `GET /child-view/{child_id}/audit`. ID trong liên kết không phải bằng chứng quyền truy cập; server phải kiểm tra quyền thiết bị. Không truyền token bằng query hay lưu token ở localStorage.

## Luồng dữ liệu thay đổi

1. Web → `PUT /children/{id}/policy`: các trường luật trong CONTRACT, không tự tạo HMAC, version, policy_id hoặc thời gian ký; session cookie cùng origin và CSRF token cho ghi.
2. Server tăng version, ký và agent đồng bộ qua heartbeat theo phần việc Huy/Dương. Web chỉ báo máy chủ nhận, không khẳng định agent đã áp dụng.
3. Phụ huynh/trẻ → endpoint audit tương ứng → hiển thị `who`, `at`, `ip`, `old`, `new` bằng text, không chèn HTML.

## Các điểm cần nhóm trưởng chốt trước khi tích hợp

- Server hiện chỉ có khung trống. Chưa kiểm thử server thật hay agent. CONTRACT không định nghĩa GET luật hiện tại cho phụ huynh: giao diện ghi rõ bản nháp mới, không giả rằng đã tải luật đang áp dụng. Cần thống nhất cách đọc lại luật trước khi dùng để sửa luật sản xuất.
- Payload PUT gửi các mục chỉnh được trong Policy JSON. `offline` không chỉnh vì quyết định offline vẫn chưa chốt. Huy cần xác nhận server giữ nguyên các mục không gửi và cấp các trường do server sở hữu.
- Audit được đọc dạng mảng bản ghi DB (`who`, `at`, `ip`, `old`, `new`); CONTRACT chưa định nghĩa response envelope. Cần Huy xác nhận.
- CSRF dùng meta `csrf-token` hoặc cookie đọc được `csrf_token`, header `X-CSRF-Token`; session cookie vẫn HttpOnly. Cần Huy xác nhận tên cơ chế hiện có. Không có CSRF thì trang từ chối ghi.
- Sáu khóa nhóm và các fixture DNS xem `data/README.md`; dữ liệu mô phỏng không thay thế đo mạng thật.
- Luôn miễn chặn 111; giao diện yêu cầu phụ huynh điền cổng trường và dịch vụ khẩn cấp vào `exempt`, từ chối miền chặn trùng miễn chặn. Bảo đảm miễn chặn hoàn chỉnh (kể cả cuộc gọi OS, chặn theo danh mục/app) vẫn thuộc agent/server.

## Kiểm chứng

Chạy `node --test tests/test_dashboard_l2.mjs tests/test_dashboard_l1.mjs tests/test_dashboard_ping.mjs` từ gốc dự án. Các kiểm thử kiểm tra schema lịch, payload, kiểm tra đầu vào và tính nhất quán CSV. Chưa xác nhận thao tác pointer trên thiết bị cảm ứng thật.

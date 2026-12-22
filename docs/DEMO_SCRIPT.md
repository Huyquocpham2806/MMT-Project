# Kịch bản demo OGK — 6 phút 30 giây

**Trạng thái 26/11/2026: đã soạn, chưa quay video.** `demo/` hiện chỉ có file giữ chỗ. Chưa có video.mp4 hoặc footage Server/Agent thật. Không ghép số liệu mock thành bằng chứng thực thi.

## Chuẩn bị

- Dùng VM/snapshot với tài khoản, tên trẻ và miền mẫu; đóng thông báo cá nhân. Không để token/mật khẩu/code thật xuất hiện trong video.
- Hiện nhãn **DEMO GIẢ LẬP** khi dùng `node tests/demo_server.mjs 8765`. Mọi nút khóa trong fixture chỉ là phản hồi giả, không khóa OS.
- Nếu Server/Agent thật đã ghép: dùng VM riêng, ghi build và evidence, tắt nguồn khóa cạnh tranh; có người mở khóa thủ công. Không khóa máy chính.
- Chạy test (`python tests/run_l6.py --out docs/results/<tên-đợt>`), giữ báo cáo thô mới nhất cùng [M4](M4_TUAN.md) và [5 kịch bản](L6_INTEGRATION.md) để giải thích. Chỉ đưa số M4 thật khi đã đo đủ mẫu.

| Mốc | Hình/thao tác | Lời dẫn gợi ý | Giới hạn phải nói |
|---|---|---|---|
| 0:00–0:35 | Trang Gia đình, giới thiệu nhóm | “OGK giúp trẻ và bố mẹ cùng quản lý giờ dùng máy. Trẻ biết ứng dụng đang chạy và được giải thích khi bị chặn.” | Chỉ tên app/domain, thời lượng/thời điểm; không đọc nội dung |
| 0:35–1:20 | Đăng nhập giả, chọn trẻ, tạo mã, thiết bị Online | “Phụ huynh tạo mã một lần để ghép máy của con. Mã có hạn 10 phút.” | Hiện tại mã/Online là fixture; enrollment thật chờ Huy/Dương |
| 1:20–2:20 | Luật: quota, lịch 7×48, miễn chặn, SafeSearch, Lưu, audit | “Mỗi ô là 30 phút. Tôi đặt giờ và ghi rõ người đặt luật. Server nhận luật rồi Agent mới tải và kiểm chữ ký.” | Không nói máy đã áp dụng chỉ vì HTTP thành công |
| 2:20–3:00 | Báo cáo ngày/tuần và màn hình trẻ | “Hai màn hình dùng cùng nguồn số liệu. Trẻ xem được hôm nay mình dùng gì và ai đổi luật.” | Data mock; schema thật chưa chốt |
| 3:00–3:50 | Xin giờ/chặn nhầm trong danh sách, Đồng ý/Từ chối; Khóa/+15 | “Trẻ chủ động gửi lý do. Phụ huynh phản hồi. Giao diện phân biệt nhận lệnh và thực thi.” | Không khẳng định khóa <5s. Tray GUI chỉ quay khi đã chạy thật; chưa có footage thì giải thích code/test, không dựng video giả |
| 3:50–4:20 | Xóa: hủy bước 1; xác nhận bước 1 rồi hủy bước 2 | “Có hai bước xác nhận. Hủy thì không gửi yêu cầu. Purge máy offline phải chờ đồng bộ.” | Chỉ thao tác dữ liệu giả; không xóa hồ sơ thật |
| 4:20–5:15 | Terminal test và evidence | “46 ca pytest, 33 Node đã qua; đây là unit/component và fixture, chưa phải 5 bài tích hợp thật.” | Nêu 0/5 integration thực tế; show đúng ngày/build |
| 5:15–6:00 | M4 CLI/help và bảng trạng thái | “CPU/RAM lấy theo PID; DNS có đối chứng; mỗi nhóm ít nhất 30 mẫu. p95 là phần tử 29 khi n=30.” | M4 thật chưa chạy; không vẽ biểu đồ số đo bịa |
| 6:00–6:30 | Tổng kết trách nhiệm và bước tiếp | “Tuấn đã bàn giao UI, test, công cụ và tài liệu. Cần Huy/Dương ghép Server, Service, observer rồi đo trên VM.” | Chưa chứng nhận cài 15 phút/lock5s/HMAC/offline thực tế |

## Khi có hệ thống thật

Thay các đoạn fixture bằng footage có evidence IT01–IT05. Quota 3 phút +60 giây ân hạn có thể quay liên tục rồi tua nhanh đoạn chờ, ghi rõ tốc độ và đồng hồ thực; không cắt để làm sai độ trễ. Đo lock trong đoạn thời gian thực; bảng 30 mẫu đưa cạnh file raw. Giữ tổng 5–7 phút bằng cách rút phần giới thiệu/test CLI, không bỏ giải thích quyền riêng tư.

Checklist trước xuất video: 5–7 phút, chữ đọc được, tiếng Việt rõ, phụ đề nếu cần, không lộ token/dữ liệu cá nhân, phân biệt mock/thật, số liệu khớp CSV, ghi build. Tuấn quay/xuất `demo/video.mp4` khi đủ footage; file chưa được tạo trong lần này.

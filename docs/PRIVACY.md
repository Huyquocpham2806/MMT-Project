# OGK — Quyền riêng tư của trẻ và gia đình

OGK hỗ trợ quản lý thời gian cho trẻ 6–11 tuổi, minh bạch với trẻ. Biểu tượng luôn hiện. Không đọc nội dung, theo dõi lén hoặc gửi dữ liệu sử dụng đến dịch vụ bên thứ ba. Thư viện biểu đồ được phục vụ từ máy chủ OGK, không dùng CDN.

## Dữ liệu sự kiện

Đây là chính sách lưu giữ yêu cầu cho hệ thống. Tự xóa sau 90 ngày thuộc triển khai Server/Agent, chưa được giao diện chứng minh hoặc thực hiện thay.

| Trường | Nội dung và mục đích | Thời hạn lưu | Ai được xem |
|---|---|---|---|
| `ts` | Thời điểm UTC ISO-8601, xếp sự kiện theo thời gian | Tối đa 90 ngày | Phụ huynh sở hữu hồ sơ, trẻ của hồ sơ; thành phần hệ thống được cấp quyền xử lý |
| `device_id` | Gắn sự kiện với máy đã ghép đôi | Tối đa 90 ngày cho bản ghi sự kiện | Như trên; giao diện báo cáo chỉ cần số liệu tổng hợp |
| `child_id` | Gắn số liệu với đúng trẻ và kiểm tra quyền truy cập | Tối đa 90 ngày cho bản ghi sự kiện | Như trên |
| `type` | Một trong 9 loại sự kiện đã chốt, phân biệt sử dụng/chặn/nhắc giờ/yêu cầu/mở thêm giờ | Tối đa 90 ngày | Như trên |
| `subject` | Tên ứng dụng hoặc tên miền đăng ký đã chuẩn hóa; giải thích mục đang dùng/bị chặn | Tối đa 90 ngày | Như trên |
| `duration_sec` | Số giây sử dụng, tổng hợp biểu đồ và Top 10 | Tối đa 90 ngày | Như trên |
| `policy_id` | Liên hệ sự kiện với luật đã áp dụng | Tối đa 90 ngày cho bản ghi sự kiện | Như trên |

Không thêm trường vào sự kiện. `idempotency_key` là metadata kỹ thuật chống gửi trùng theo CONTRACT, không hiển thị trong báo cáo; cần xóa cùng bản ghi theo hạn lưu. Báo cáo không có URL đầy đủ, đường dẫn, query string, tiêu đề cửa sổ, phím gõ, ảnh màn hình hay nội dung tin nhắn/email/tài liệu. Không lưu dữ liệu báo cáo trong localStorage hoặc bộ nhớ bền vững của trình duyệt.

## Các dữ liệu khác cần phân biệt

- Luật và audit: người đặt luật, thời điểm, IP và giá trị trước/sau theo CONTRACT. Dùng để cả phụ huynh và trẻ biết ai đổi luật. Không bổ sung chúng vào 7 trường sự kiện. Huy cần chốt thời hạn và cơ chế xóa các bảng này; mục tiêu dữ liệu hoạt động không quá 90 ngày, trừ thông tin tài khoản/ghép đôi cần cho dịch vụ.
- Yêu cầu do trẻ chủ động viết: loại xin thêm giờ/chặn nhầm, đối tượng và lời nhắn. Chỉ phụ huynh sở hữu và trẻ liên quan được xem; mục tiêu xóa sau tối đa 90 ngày. Không yêu cầu trẻ nhập mật khẩu, thông tin riêng tư hoặc URL đầy đủ. Backend phải xác thực quyền, hạn lưu và xóa; UI không tự xác nhận chúng đã được bảo đảm.
- Token/khóa là dữ liệu xác thực, không phải dữ liệu báo cáo; không ghi vào log, query hay localStorage. Token cục bộ lấy từ môi trường triển khai, khóa thiết bị do phần khác quản lý.

## Xem và yêu cầu xóa

Phụ huynh xem báo cáo ngày/tuần và trẻ xem “Hôm nay em đã dùng gì” bằng API dành cho trẻ. Cùng một ngày phải lấy cùng nguồn tính toán, không suy diễn thời gian dùng web từ số lần DNS query. Không cộng thời gian app và web thành tổng nếu có trùng thời gian.

Nút xóa yêu cầu xác nhận hai bước: đồng ý xóa hồ sơ đang chọn, rồi nhập đúng `XÓA`. Hủy bất kỳ bước nào đều không gửi DELETE. Giao diện báo Server chấp nhận hay trả lỗi theo HTTP; khi Server nhận yêu cầu, chưa đồng nghĩa bộ đệm ở máy trẻ đã bị xóa. Huy/Dương chịu trách nhiệm purge, xóa bản sao/bộ đệm và xác nhận hoàn tất. Server phải kiểm tra quyền sở hữu cho cả đọc, xóa, phản hồi yêu cầu và lệnh khẩn; ID trong liên kết không phải bằng chứng quyền.

## Dành cho em

OGK giúp em và bố mẹ cùng sắp xếp giờ học, giờ chơi. Em luôn thấy biểu tượng OGK khi ứng dụng chạy. Em có thể xem hôm nay mình dùng những ứng dụng và trang nào, trong bao lâu. OGK không đọc tin nhắn, bài làm hay các phím em gõ, cũng không chụp màn hình của em.

Nếu một ứng dụng hoặc trang bị chặn, em được biết vì sao và ai đặt luật. Em có thể xin thêm giờ hoặc nói với bố mẹ rằng trang bị chặn nhầm. Chỉ viết lý do ngắn, không gửi mật khẩu hay chuyện riêng tư. Dữ liệu sử dụng cần được xóa sau 90 ngày; bố mẹ cũng có thể yêu cầu xóa sớm hơn. Cổng trường, tổng đài 111 và dịch vụ khẩn cấp phải luôn được miễn chặn.

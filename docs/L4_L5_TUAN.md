# Bàn giao L4 rồi L5 — Tuấn

## Phạm vi và thứ tự

Đọc AGENTS, CHIA_VIEC mục 3.3 và CONTRACT v0.1 trước khi sửa; git status sạch lúc bắt đầu. Hoàn thành L4 và chạy 23 test Node (L0–L2 + L4) trước khi triển khai L5. Chỉ sửa dashboard, agent/tray, tests và tài liệu của Tuấn. Không thay CONTRACT, Server, sync, common hoặc lõi Agent; không commit/push/merge.

## Điểm mở giao diện

Từ trang Gia đình chọn “Báo cáo sử dụng và đồng hành cùng con”. Phụ huynh chọn hồ sơ, ngày/tuần, xem báo cáo, lệnh khẩn và yêu cầu. Liên kết “Hôm nay em đã dùng gì” mở `reports.html?view=child&child_id=...`; chỉ gọi GET `/child-view/{id}/today`, ẩn xóa/lệnh/phản hồi và không gọi API phụ huynh. Server phải xác thực thiết bị đã ghép đôi; query child_id không cấp quyền.

Thư viện Chart.js dùng file vendor có sẵn. Số liệu biểu đồ có danh sách chữ để đọc khi canvas/thư viện lỗi. Có trạng thái đang tải, lỗi, rỗng; không thay lỗi bằng số 0. Không lưu báo cáo trong localStorage, không tự dựng dữ liệu demo khi chạy thật.

## Theo từng file và hàm

- `dashboard/api.mjs`: `createApi()` tách từ hàm API L2 để dùng chung với policy/report/controls. GET đọc JSON; mọi thao tác ghi bắt buộc CSRF, cookie cùng origin, no-store, từ chối redirect. Mutation chỉ xét HTTP 2xx, không đoán JSON response. Meta `csrf-token`/cookie `csrf_token`, header `X-CSRF-Token` được giữ từ L2, vẫn cần Huy xác nhận cơ chế thực tế.
- `dashboard/policy.mjs`: dùng API chung; không đổi endpoint hay payload luật L2. Test L2 được nối cùng client thật, không bỏ qua kiểm tra CSRF.
- `dashboard/reports.html`, `reports.mjs`: `mountReports()` dựng chế độ phụ huynh/trẻ; `load()` gọi endpoint theo hồ sơ và khoảng thời gian; generation loại kết quả cũ sau khi đổi hồ sơ, đổi khoảng hoặc xóa. Dữ liệu hiển thị bằng textContent; Chart bị hủy trước khi đổi dữ liệu. `remove()` khóa thao tác trong lúc xóa, gửi DELETE chỉ sau đủ hai xác nhận, xóa số liệu khỏi màn hình khi Server chấp nhận và hủy danh sách yêu cầu cũ. Không khẳng định đã purge máy trẻ.
- `dashboard/report-model.mjs`: `validateReport()` kiểm tra DTO nội bộ, thời lượng không âm, số lần chặn nguyên, mốc UTC, lấy Top 10 theo thời lượng; chỉ cho tên app và miền tối thiểu hợp lệ. `safeDomain()` là bộ kiểm tra bảo thủ: hai nhãn, hoặc ba nhãn với các hậu tố VN edu/gov/com/net/org.vn; không phải thư viện Public Suffix List, không tự cắt URL hay subdomain để đoán miền. `deleteData()` xác nhận đồng ý bước 1 rồi nhập chính xác XÓA bước 2; hủy thì không gọi API.
- `dashboard/integration.mjs`: các điểm nối JSON **chưa có trong CONTRACT**. Mặc định báo rõ cần Huy chốt, không giải mã phỏng đoán và không gửi body phản hồi tự đặt tên. Test tiêm adapter giả, không đưa fixture vào mã chạy thực tế.
- `dashboard/controls.mjs`: `mountControls()` dùng hồ sơ đã tải ở L4; `commandBody()` chỉ tạo lock/unlock/add_time (15 phút cho add_time). `send()` chống bấm lặp, giữ hồ sơ cố định trong lúc gửi và luôn nói “Server đã nhận, chưa xác nhận thực thi”. `loadRequests()` dựng lời nhắn bằng text; `respond()` nhận quyết định/lời nhắn nội bộ rồi gọi encoder đã chốt trước POST. `clear()` loại danh sách/kết quả đang chờ sau khi xóa.
- `agent/tray/l5.py`: `request_payload()` chỉ tạo kind/subject/note, lý do 1–500 ký tự; tên app hoặc miền tối thiểu, không nhận URL ở subject; không tự thêm trường vào event. `RequestClient.send_request()` tái sử dụng LocalClient L3 (token môi trường, loopback, bỏ proxy, chặn redirect) để POST `/request`. `send_child_request()` phân biệt nhận tại Service với phụ huynh duyệt, không log lời nhắn/token và không tự gửi lại khi timeout. `install_request_ui()` mở hai form; HTTP chạy nền, hàng đợi đưa kết quả về luồng Tk, khóa nút khi đang gửi và giữ lý do khi lỗi để trẻ quyết định thử lại.
- `agent/tray/__main__.py`: gắn hai nút mới vào cửa sổ hiện có, dùng last_block chỉ để gợi ý subject đã qua kiểm tra. Giữ cơ chế quota/ân hạn/hiện icon L3. Định dạng Black; các catch rộng vốn có được chú thích vì là ranh giới UI/polling, tránh log dữ liệu trẻ.
- `docs/PRIVACY.md`: bảng đúng 7 trường sự kiện, mục đích/quyền xem/hạn 90 ngày; phân biệt request/audit/token; bản dễ hiểu cho trẻ; ghi rõ hạn lưu/purge là trách nhiệm triển khai Server/Agent.

## Luồng dữ liệu thay đổi

1. Web phụ huynh → GET reports(day/week), DELETE data, POST commands; cookie + CSRF cho ghi. Trẻ → GET today riêng; không gửi event từ giao diện.
2. Tray → POST local `/request` với kind/subject/note + token cục bộ → Service chuyển tiếp POST `/requests` bằng xác thực thiết bị. Không cho Tray dùng token Server hoặc mở WebSocket thay Service.
3. GET requests → adapter → danh sách; quyết định/lời nhắn → encoder → POST respond. Mọi ghi nhận nhận lệnh/yêu cầu chỉ phản ánh HTTP, không tạo xác nhận thực thi giả.

## Các điểm Huy/Dương phải chốt để ghép thật

1. **JSON reports/today chưa định nghĩa.** Huy cần cung cấp envelope/trường, đơn vị thời lượng, bucket ngày/giờ, múi giờ và cách tính tổng không trùng app/web. Hai endpoint phải cùng nguồn tính toán cho cùng ngày. Không suy ra thời lượng web từ số lần DNS query. Sau đó nối `decodeReport()` cho cả hai endpoint; có thể phải tách decoder nếu response khác nhau.
2. **JSON danh sách requests và body respond chưa định nghĩa.** Chốt ID, kind, subject, note, trạng thái đang chờ, quy tắc lời nhắn và body quyết định. Nối `decodeRequests()` (lọc chỉ yêu cầu đang chờ) và `encodeResponse()`. Hiện bản chạy thật chưa có danh sách/phản hồi hoạt động; GET có thể gọi, nhưng adapter báo chưa tích hợp; POST respond không gửi dữ liệu đoán.
3. **DTO nội bộ để test UI, không phải schema API:** report `{totalSec, blockedCount, buckets:[{ts,durationSec}], apps:[{subject,durationSec}], domains:[{subject,durationSec}]}`; request `{id,kind,subject,note}`; quyết định `{approved,note}` trước encoder. Adapter chịu trách nhiệm chuyển từ wire schema đã được Huy chốt. Không copy tên DTO vào CONTRACT hoặc Server mà chưa thống nhất.
4. **Token/CSRF:** local Bearer giữ cùng L3, cần Huy xác nhận header; cơ chế phiên trẻ chưa được CONTRACT mô tả chi tiết, trang dùng cookie cùng origin theo cách L2 hiện có, không đưa token vào URL/localStorage. Server phải kiểm tra quyền sở hữu ở DB cho tất cả endpoint; ẩn nút không thay kiểm tra quyền.
5. **Request Tray:** dùng cùng kind/subject/note của POST `/requests` cho local POST `/request` theo mô tả chuyển tiếp. Xin giờ gửi subject rỗng vì không chỉ app/domain cụ thể; Huy cần xác nhận quy ước này. Response chỉ xét HTTP 2xx là Service nhận; chưa chứng minh chuyển tiếp đến Server, phụ huynh thấy hoặc đã duyệt. Chưa có idempotency cho requests: timeout có thể đã gửi, UI không tự retry và nhắc kiểm tra trước khi gửi lại.
6. **Lệnh khẩn:** body lock/unlock chỉ cmd; add_time thêm minutes=15. Cần Huy xác nhận minutes có thể bỏ với lock/unlock theo ví dụ CONTRACT. Không có command_id/ACK/schema hay endpoint chứng nhận thực thi: UI không báo đã thực thi. Unlock Windows không tự đăng nhập hay bỏ qua mật khẩu; Dương cần thống nhất ý nghĩa mở khóa luật. Không có sửa đổi lõi khóa L3 trong phần này.
7. **Đo dưới 5 giây:** chạy cùng Dashboard + Server + Service/Tray trên máy trẻ, đo tối thiểu từ lúc bấm đến trạng thái khóa thực tế; bao gồm mọi bước truyền WS và thực thi, không lấy thời gian HTTP POST làm độ trễ khóa. Đây là kiểm thử tích hợp còn phải làm, chưa có số đo.
8. **90 ngày và purge:** Huy/Dương thực hiện TTL Server, cache/offline Agent, audit/requests và xóa các bản sao liên quan; cần xác nhận tiến độ xóa máy offline. Nút UI không thay thế cơ chế đó. Miễn chặn trường học/111/khẩn cấp thuộc bộ thực thi hiện có, không bị các form mới sửa.

## Kiểm chứng và giới hạn

Kết quả cuối: 32/32 test Node, 33/33 pytest; Black và Ruff kiểm tra các file Python được sửa. Kiểm tra giao diện hai chế độ ở viewport 375×812 bằng browser và fixture tiêm trong phiên kiểm thử: Chart.js nội bộ đã tạo chart, báo cáo và form yêu cầu hiển thị qua accessibility snapshot, không tràn ngang. Không có fixture hoặc static test server được thêm vào mã sản phẩm; kiểm tra này không chứng minh endpoint Server thật đã hoạt động.

Chạy bộ Node hiện có cùng L4/L5 bằng `node --test tests/test_dashboard_ping.mjs tests/test_dashboard_l1.mjs tests/test_dashboard_l2.mjs tests/test_dashboard_l4.mjs tests/test_dashboard_l5.mjs`.

Chạy Tray và DNS hồi quy bằng `python -m pytest tests/test_tray.py tests/test_tray_l3.py tests/test_tray_l5.py tests/test_check_domains.py -q`. Không mở GUI hoặc khóa máy thật trong test. Đã bổ sung pytest/Black/Ruff vào môi trường kiểm thử vì môi trường cũ thiếu công cụ; không đổi dependency/config của Server/Agent.

Test Node dùng API/DOM giả và adapter được tiêm rõ ràng: biểu đồ, Top 10, endpoint ngày/tuần/trẻ, hai bước xóa, lỗi HTTP/CSRF, lệnh đúng payload, phản hồi Đồng ý/Từ chối và không gửi body khi thiếu adapter. Test Python dùng mock HTTP cho thành công, timeout, 401, redirect, token thiếu và đầu vào sai. Kiểm tra Win32/DNS L3 tiếp tục bằng mock, không phải đo mạng thật.

Môi trường Python hiện là 3.10.11, chưa chứng nhận Python 3.11 theo yêu cầu triển khai. Còn phải thử GUI Tray trên Windows 10/11 trong phiên trẻ, các server endpoint thật, đồng bộ thời gian và ACK/purge. Giao diện không có dữ liệu giả khi chạy thật.

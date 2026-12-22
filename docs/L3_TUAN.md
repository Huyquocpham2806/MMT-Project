# Bàn giao L3 — Tuấn

Phạm vi sửa: `agent/tray/`, `tests/`, tài liệu bàn giao và AI_USAGE trong `docs/`. Không sửa dashboard (kể cả `policy-model.mjs`), Service, Server, dữ liệu hay CONTRACT.

## Đã triển khai

- Tray hiện rõ và mở cửa sổ đồng hành trong phiên của trẻ; nút đóng thu nhỏ cửa sổ. Cửa sổ giải thích app/trang bị chặn dùng `last_block.subject`, `reason`, `set_by`. Cùng một thông báo liên tiếp không bật lại; API không có ID nên không phân biệt được hai lần chặn giống hệt nhau giữa hai lần poll.
- Đọc `GET /status` mỗi giây qua loopback, timeout 2 giây, Bearer lấy từ `OGK_LOCAL_TOKEN`; không dùng HTTP proxy môi trường, từ chối redirect trước khi gửi token ra nơi khác. Không lưu token/log payload.
- Hiện thời gian còn lại; nhắc khi qua mốc 10/5/1 phút. Bắt đầu giữa một mốc chỉ hiện một nhắc phù hợp. Khi `remaining_min=0`, dành 60 giây lưu bài, đếm bằng monotonic, gọi `LockWorkStation` một lần trong phiên người dùng. Cộng giờ hủy ân hạn. Mất kết nối không gọi khóa; khi kết nối lại sẽ bắt đầu lại ân hạn nếu vẫn hết giờ. Đây là cách xử lý UI tạm thời, cần chốt với Dương trước tích hợp.
- Hàm `idle_seconds()` chỉ lấy tuổi của lần tương tác cuối qua `GetLastInputInfo`, không lấy nội dung phím. Màn hình “Ứng dụng này ghi nhận gì về em” dùng nội dung giải thích cục bộ, không phát sinh telemetry.
- Chỉ bắt đầu ân hạn/khóa khi Service cung cấp đủ subject, reason, set_by trong last_block. Thiếu thông tin thì hiện lời nhờ bố mẹ kiểm tra và chưa khóa. Service phải gửi last_block của quyết định quota/lịch hiện tại, không trả lại thông báo app cũ làm lý do khóa.
- Script DNS đọc toàn bộ CSV hiện có (60 miền, gồm 20 giáo dục). Đo A/IN qua UDP loopback, kiểm tra transaction/question, không tính timeout/SERVFAIL/gói lỗi là bị chặn. NXDOMAIN hoặc toàn bộ A là loopback/unspecified chỉ tính bị chặn khi resolver đối chứng trả A hợp lệ. Đây là phép đo DNS IPv4, chưa bao gồm IPv6, DoH hay bypass.

## Luồng dữ liệu thay đổi

1. Tray → Service: chỉ GET `/status` đã có trong CONTRACT, token môi trường; chưa gửi idle vì chưa có giao thức.
2. Service → Tray: remaining_min/state/last_block → nhắc giờ, ân hạn, thông báo lý do và người đặt luật; không tạo event hoặc lưu nội dung.
3. Test → hai DNS resolver loopback → thống kê tỷ lệ chặn và chặn nhầm, không gửi báo cáo đến bên thứ ba.

## Chạy và kiểm chứng

Chạy `python -m agent.tray` trên Windows trong phiên trẻ, sau khi cài `pystray`, Pillow và có Tkinter. Cấp `OGK_LOCAL_TOKEN` từ môi trường triển khai, không đưa token vào mã nguồn hay dòng lệnh. Không chạy tray dưới tài khoản SYSTEM.

Test không mở GUI/không khóa máy thật:

```powershell
python -m unittest discover -s tests -p 'test_*l3.py' -v
python -m unittest discover -s tests -p 'test_check_domains.py' -v
```

Đã qua 16 test unittest (gồm hồi quy gate tray) và 15 test Node L0–L2. Các test mới cũng có thể được pytest thu thập. Môi trường hiện tại là Python 3.10.11, thiếu pytest/black/ruff; đã chạy bằng unittest, chưa chạy black/ruff hay chứng nhận runtime 3.11 yêu cầu của dự án. Chưa test GUI và Win32 trên phiên trẻ thật.

Đo DNS thật sau khi Dương cung cấp proxy và resolver fixture đối chứng:

```powershell
python tests/check_domains.py --port 53 --baseline-port 5353
```

Resolver 5353 là fixture cục bộ chưa lọc, cần có A cho các miền `.test`; proxy 53 dùng cùng nguồn nhưng áp luật theo cột expected. Script không thay DNS hệ thống, không dựng Service, không cài luật. Mã thoát 0 khi chặn ≥95%, đủ ≥20 miền giáo dục và không chặn nhầm, tất cả miền allow đúng và không có phép đo chưa kết luận; ngược lại mã 1. Không được dùng kết quả mock làm bằng chứng đạt ≥95% mạng thật.

## Điểm cần Huy/Dương nối tiếp (không sửa ngoài phạm vi)

- CONTRACT chưa có endpoint/trường gửi idle, heartbeat hiện diện tray hay yêu cầu dừng Service. Cần nhóm trưởng chốt hợp đồng trước khi gửi idle và để Service tự dừng khi icon/UI mất. Hiện chỉ Tray tự dừng, **chưa bảo đảm Service dừng theo**.
- Chốt state, ý nghĩa `next_lock_at`, nguồn ân hạn và người đặt quota. UI hiện dựa trên remaining_min, chưa dùng next_lock_at vì chưa rõ đó là lúc hết quota hay hết ân hạn. Không nên đồng thời bật cơ chế khóa độc lập của Service trước khi thống nhất. Status cần mang đủ lý do và người đặt luật khi khóa theo quota/lịch; schema hiện chưa đảm bảo việc này.
- Chốt header Bearer của token cục bộ và cấp token từ Service; CONTRACT mới ghi “token cục bộ”. Chưa có Service để kiểm tra kết nối thật.
- Dương nối đo idle và trạng thái khóa phiên vào timekeeper; quota/lịch, nhận diện app, DNS/SafeSearch và miễn chặn khẩn cấp thuộc phần Dương. Không thay thế bằng logic thu thập trong Tray.
- Cần test máy Windows thật: icon xuất hiện/mất, idle >5 phút, quota 3 phút + 60 giây, cộng giờ/mất kết nối, lời giải thích app/domain, khóa đúng phiên trẻ và phép đo DNS. Chưa có số đo DNS thật trong lần triển khai này.

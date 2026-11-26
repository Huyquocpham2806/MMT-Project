# OGK — Đồng hành cùng trẻ quản lý thời gian dùng máy

Ứng dụng cho trẻ 6–11 tuổi và phụ huynh: minh bạch, có biểu tượng luôn hiện, giải thích lý do chặn, không theo dõi lén.

**Huy**: Server/đồng bộ/bảo mật. **Dương**: lõi Agent Windows/DNS. **Tuấn**: Dashboard/Tray/kiểm thử/tài liệu.
Đọc [phân công](CHIA_VIEC.md), [quy tắc](AGENTS.md) và [hợp đồng](docs/CONTRACT.md).

## Trạng thái ngày 26/11/2026

Dashboard L0–L5 và Tray có code/test độc lập. [Server](server/) chỉ có file giữ chỗ; Service, timekeeper, appctl, dnsproxy, sync và common/HMAC chưa có trong checkout. **Chưa chạy được toàn bộ OGK**, chưa có lệnh cài Service/Uvicorn đã kiểm chứng. Báo cáo và phản hồi yêu cầu cần chốt JSON ở [điểm nối](dashboard/integration.mjs).

Kết quả: **46/46 pytest, 33/33 Node**, không skip; Python **3.10.11**, Node **24.11.1**, Windows build **26200**. [Bằng chứng](docs/results/l6-2026-11-26/summary.json). Chưa chứng nhận Python 3.11 hoặc cài VM sạch ≤15 phút.

## Kế hoạch chuẩn bị trong 15 phút

Đây là mục tiêu chưa đo, dành cho **VM thử nghiệm** có Python 3.11 (kèm Tkinter), Node.js và bản sao repo. Tải/cài prerequisite trước buổi demo; thời gian mạng chưa được tính là đã kiểm chứng.

| Thời gian dự kiến | Thao tác |
|---|---|
| 0–3 phút | Mở PowerShell ở gốc repo, kiểm phiên bản |
| 3–7 phút | Tạo môi trường và cài công cụ test |
| 7–11 phút | Chạy test, giữ kết quả thô |
| 11–15 phút | Mở demo giao diện giả lập |

Trên VM sạch, không ghi đè môi trường Python đang dùng:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r tests/requirements-l6.txt
node --version
.\.venv\Scripts\python.exe tests/run_l6.py --out docs/results/l6-vm-first-run
```

Bootstrap Python 3.11/cài máy sạch ở trên chưa được chạy trong lần bàn giao này. Các script/test đã được chạy với môi trường hiện có 3.10.11; không cần activate hoặc thay ExecutionPolicy. Mỗi lần dùng output mới, công cụ từ chối ghi đè. Requirements chỉ phục vụ test/M4, không thay dependencies Server/Agent; package versions đã dùng nằm trong kết quả.

## Demo giao diện giả lập

```powershell
node tests/demo_server.mjs 8765
```

Mở `http://127.0.0.1:8765/index.html` trên cùng máy. Terminal hiện `[L6][web] MOCK ONLY`, trang có banner **DEMO GIẢ LẬP**. Dùng email mẫu `parent@example.test` và chuỗi tự nhập chỉ cho demo, không dùng mật khẩu thật. Fixture không có xác thực tài khoản thật, không lưu mật khẩu, dữ liệu giả chỉ ở RAM.

1. Đăng nhập → xem hồ sơ/thiết bị giả, tạo mã `DEMO1234` (không ghép Agent thật).
2. Luật dùng máy → điền người đặt luật, tô lịch, xác nhận, Lưu → audit giả.
3. Báo cáo ngày/tuần → màn hình trẻ → Đồng ý/Từ chối yêu cầu giả.
4. Khóa/Mở/+15 phút chỉ trả HTTP giả, **không khóa Windows**. Xóa hai bước chỉ xóa RAM giả. Dùng Chrome/Edge có `confirm` và `prompt`.
5. Ctrl+C dừng; chạy lại khôi phục dữ liệu mẫu.

Máy chủ demo chỉ bind loopback, không liên hệ Agent hoặc bên thứ ba. Adapter giả được phục vụ trong test server, không sửa Dashboard. Không dùng demo để chứng minh khóa ≤5s, HMAC, offline hay tỷ lệ chặn.

## Test và M4

```powershell
node --test tests/test_dashboard_ping.mjs tests/test_dashboard_l1.mjs tests/test_dashboard_l2.mjs tests/test_dashboard_l4.mjs tests/test_dashboard_l5.mjs tests/test_l6_demo.mjs
.\.venv\Scripts\python.exe -m pytest tests -v
.\.venv\Scripts\python.exe tests/measure_m4.py --help
```

[Hướng dẫn M4](docs/M4_TUAN.md) có lệnh CPU/RAM, DNS và flow 30 mẫu/nhóm. Flow chỉ trên VM/thiết bị thử nghiệm, sau khi có adapter observer thật. Template cố ý dừng; HTTP 2xx không chứng minh thiết bị đã áp dụng.

## Chạy hệ thống đầy đủ

Điểm vào Tray có sẵn là `python -m agent.tray`, cần pystray/Pillow/Tkinter và Service/token cục bộ. L6 chưa chạy GUI Tray hoặc cài Service; không gọi một Tray rời là Agent đầy đủ. Không đưa token vào tài liệu/ảnh/command history.

Huy/Dương cần bổ sung mã và giao thức còn thiếu, rồi nhóm chạy [5 kịch bản tích hợp](docs/L6_INTEGRATION.md), M4 và cài VM sạch có bấm giờ. Chỉ sau đó mới xác nhận mốc 15 phút, khóa ≤5s và purge.

Tài liệu: [L6 và phần báo cáo](docs/L6_TUAN.md), [kịch bản video 6:30](docs/DEMO_SCRIPT.md), [L4–L5](docs/L4_L5_TUAN.md), [quyền riêng tư](docs/PRIVACY.md), [khai báo AI](docs/AI_USAGE.md).

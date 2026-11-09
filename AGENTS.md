# AGENTS.md – Ngữ cảnh cho AI (dán/đính kèm mỗi khi vibe code)

## Dự án
OGK: ứng dụng hỗ trợ phụ huynh quản lý thời gian dùng máy tính của trẻ 6–11 tuổi.
Triết lý: **công cụ đồng hành, minh bạch với trẻ, KHÔNG phải phần mềm theo dõi lén.**

## Kiến trúc (3 khối)
- `/agent`  : chạy trên Windows 10/11 của trẻ. Python 3.11, pywin32, psutil. Gồm Windows Service (SYSTEM) + Tray UI (quyền user).
- `/server` : FastAPI + SQLAlchemy + SQLite + Uvicorn. REST + WebSocket.
- `/dashboard`: web cho phụ huynh + màn hình "Hôm nay em đã dùng gì" cho trẻ (HTML/JS đơn giản, dùng được trên điện thoại).
- `/tests`, `/docs`.

Hợp đồng giao tiếp: xem `docs/CONTRACT.md`. **Không tự đổi tên endpoint/trường JSON**; cần đổi thì báo nhóm trưởng sửa CONTRACT trước.

## Ràng buộc CỨNG (vi phạm = mất điểm hoặc bị cấm)
1. Chỉ thu thập: tên ứng dụng, tên miền cấp 2, thời lượng, dấu thời gian. KHÔNG lưu URL đầy đủ, tiêu đề cửa sổ, phím gõ, ảnh chụp màn hình, nội dung tin nhắn/email/tài liệu.
2. Không chế độ ẩn: tray icon luôn hiện; không hiện được thì agent tự dừng. Không rootkit, không ẩn tiến trình/dịch vụ.
3. Không gửi dữ liệu tới dịch vụ bên thứ ba.
4. Event schema chỉ gồm: `ts, device_id, child_id, type, subject, duration_sec, policy_id`.
   `type` ∈ {app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted}.
5. Khi chặn phải hiện lý do + ai đặt luật. Không im lặng, không giả lỗi mạng.
6. Luôn miễn chặn: cổng trường học, tổng đài 111, dịch vụ khẩn cấp; không chặn cuộc gọi khẩn cấp của OS.
7. Dữ liệu test chỉ dùng tên miền an toàn (example, trường học, báo điện tử). TUYỆT ĐỐI không dùng miền nội dung người lớn.
8. Không hardcode secret/khóa; lấy từ biến môi trường hoặc DPAPI.

## Quy ước log theo luồng (để cả nhóm "thấy" pipeline chạy)
Mọi log quan trọng theo mẫu `[L<số luồng>][agent|server|web] việc gì`, ví dụ `[L2][agent ] policy v8 verified OK, applied`.
Luồng: L0 ping · L1 ghép đôi · L2 đổi luật · L3 thực thi · L4 báo cáo · L5 lệnh khẩn/yêu cầu của trẻ. Xem `PHAN_VIEC.md (Phần 1)`.

## Phân vùng code (chỉ sửa vùng của mình, vùng khác báo chủ vùng)
- A: `agent/service.py`, `timekeeper.py`, `appctl.py`, `dnsproxy.py`, `platform_win.py`
- B: `server/`, `agent/sync.py`, `common/`
- C: `dashboard/`, `agent/tray/`, `data/`, `tests/`, `docs/`

## Quy ước code
- Python type hints, `black`, `ruff`. Log bằng `logging`, không `print`.
- Giờ lưu UTC ISO-8601; agent đếm thời gian bằng `time.monotonic()`.
- Mỗi tính năng: kèm ít nhất 1 test trong `/tests`.
- Mỗi hàm bảo mật (HMAC, token, quyền sở hữu) phải có comment giải thích vì sao.
- Chỉ sửa trong thư mục bạn sở hữu. Sửa thư mục khác → báo chủ sở hữu.

## Quy trình Git
- Nhánh: `a/<tên-việc>`, `b/<tên-việc>`, `c/<tên-việc>`. PR nhỏ < 300 dòng, người khác review (A→B→C→A).
- PR phải có mục "Luồng dữ liệu thay đổi" (3 dòng).
- Khi dùng AI: ghi 1 dòng vào `docs/AI_USAGE.md` (phần nào, công cụ nào, đã kiểm chứng ra sao).

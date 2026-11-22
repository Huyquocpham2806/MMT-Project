# AI_USAGE – Khai báo sử dụng AI (ghi NGAY khi dùng)

| Ngày | Người | Công cụ | Phần việc | Cách kiểm chứng (test/đọc code/chạy tay) |
|---|---|---|---|---|
| | | | | |
| 2026-11-09 | Nhóm trưởng | Antigravity (Claude) | Soạn CHIA_VIEC.md (chia việc 3 người) | Đối chiếu từng mục với đề (docx) và CONTRACT.md; chờ nhóm trưởng duyệt |
| 2026-11-09 | Huy (Nhóm trưởng) | Antigravity | Vẽ lại sơ đồ pipeline toàn hệ thống, tách việc riêng cho Huy/Dương/Tuấn và xuất CHIA_VIEC.docx | Kiểm tra bố cục file Word, sơ đồ hình ảnh và đối chiếu đủ các mục F1–F5, M1–M6 |
| 2026-11-13 | Tuấn | Codex (GPT-6) | L0: nút Ping Web và khung Tray UI | Node test 2/2, pytest Tray 2/2; đối chiếu phạm vi file |
| 2026-11-13 | Tuấn | Codex (GPT-6) | L1: giao diện đăng nhập, hồ sơ trẻ, mã ghép đôi, trạng thái thiết bị; Chart.js nội bộ | Node test luồng L1, kiểm tra màn hình 375px và đối chiếu endpoint với CONTRACT.md |
| 2026-11-21 | Tuấn | Codex | L2: cấu hình luật, lịch tuần, audit phụ huynh/trẻ, CSV miền an toàn | 15/15 Node test L0–L2, kiểm tra cú pháp và diff; giới hạn tích hợp ghi trong L2_TUAN.md |
| 2026-11-22 | Tuấn | Codex | L3: Tray đếm giờ/cảnh báo/ân hạn, Win32 idle/lock, giải thích chặn, quyền riêng tư; script đo DNS | 16 test unittest (gồm hồi quy gate tray), 15 Node test; Win32/DNS dùng mock, chưa đo mạng hay khóa máy thật; điểm nối Service ghi trong L3_TUAN.md |
| 2026-11-22 | Tuấn | Codex | L4 trước L5: báo cáo/child-view, xóa hai bước, lệnh khẩn, form yêu cầu Tray, API/CSRF dùng chung và PRIVACY | L4 qua 23 test Node trước L5; cuối cùng 32 Node + 33 pytest qua, Black/Ruff; kiểm tra trình duyệt 375px bằng fixture chỉ trong kiểm thử; schema/ACK/purge/đo <5s còn chờ ghép, xem L4_L5_TUAN.md |
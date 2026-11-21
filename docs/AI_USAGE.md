# AI_USAGE – Khai báo sử dụng AI (ghi NGAY khi dùng)

| Ngày | Người | Công cụ | Phần việc | Cách kiểm chứng (test/đọc code/chạy tay) |
|---|---|---|---|---|
| | | | | |
| 2026-11-09 | Nhóm trưởng | Antigravity (Claude) | Soạn CHIA_VIEC.md (chia việc 3 người) | Đối chiếu từng mục với đề (docx) và CONTRACT.md; chờ nhóm trưởng duyệt |
| 2026-11-09 | Huy (Nhóm trưởng) | Antigravity | Vẽ lại sơ đồ pipeline toàn hệ thống, tách việc riêng cho Huy/Dương/Tuấn và xuất CHIA_VIEC.docx | Kiểm tra bố cục file Word, sơ đồ hình ảnh và đối chiếu đủ các mục F1–F5, M1–M6 |
| 2026-11-21 | Huy (Nhóm trưởng) | Antigravity | Cập nhật CHIA_VIEC.md & docs/CONTRACT.md theo Sprint 3 tuần; dựng common/, server/ (L0–L5 MVP), agent/sync.py và unit test | Chạy `ruff check` (0 lỗi) và `pytest -v` (5/5 test pass: ping, auth lockout, IDOR, enroll/heartbeat, HMAC, event dedup, WS push) |
| 2026-11-21 | Huy (Nhóm trưởng) | Antigravity | Hoàn thiện toàn bộ phần của Huy: TLS/Cert Pinning (`common/tls.py`, `agent/sync.py`), `server/seed.py`, `docs/THREATMODEL.md`, `docs/PRIVACY.md`, test bảo mật/retention/WS | Chạy `ruff check` và `pytest -v` trên toàn bộ test suite |

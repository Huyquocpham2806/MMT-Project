# AI_USAGE – Khai báo sử dụng AI (ghi NGAY khi dùng)

| Ngày | Người | Công cụ | Phần việc | Cách kiểm chứng (test/đọc code/chạy tay) |
|---|---|---|---|---|
| | | | | |
| 2026-11-09 | Nhóm trưởng | Antigravity (Claude) | Soạn CHIA_VIEC.md (chia việc 3 người) | Đối chiếu từng mục với đề (docx) và CONTRACT.md; chờ nhóm trưởng duyệt |
| 2026-11-09 | Huy (Nhóm trưởng) | Antigravity | Vẽ lại sơ đồ pipeline toàn hệ thống, tách việc riêng cho Huy/Dương/Tuấn và xuất CHIA_VIEC.docx | Kiểm tra bố cục file Word, sơ đồ hình ảnh và đối chiếu đủ các mục F1–F5, M1–M6 |
| 2026-11-13 | Tuấn | Codex (GPT-6) | L0: nút Ping Web và khung Tray UI | Node test 2/2, pytest Tray 2/2; đối chiếu phạm vi file |
| 2026-11-13 | Tuấn | Codex (GPT-6) | L1: giao diện đăng nhập, hồ sơ trẻ, mã ghép đôi, trạng thái thiết bị; Chart.js nội bộ | Node test luồng L1, kiểm tra màn hình 375px và đối chiếu endpoint với CONTRACT.md |
| 2026-12-11 | Dương | Antigravity | Thiết lập `.venv`, `agent/requirements.txt`, `agent/timekeeper.py` (L2/L3/L5/M6) và 8 unit test trong `tests/test_timekeeper.py` | Chạy `ruff check` (0 lỗi), `ruff format`, `pytest` 10/10 pass; đối chiếu trực tiếp đề bài gốc, `CONTRACT.md` v1.0 và code Tray UI của Tuấn |
| 2026-12-17 | Dương | Antigravity | Hoàn thiện toàn bộ phần còn lại Khối A: `agent/platform_win.py`, `agent/appctl.py`, `agent/dnsproxy.py`, `agent/service.py` cùng 20 unit/local-integration test (`tests/test_platform_win.py`, `test_appctl.py`, `test_dnsproxy.py`, `test_service.py`) | Chạy `ruff check` (0 lỗi), `black --check` (0 lỗi), `pytest -v` (30/30 pass), kiểm chứng wire-format UDP DNS với logic `tests/check_domains.py`, DPAPI thật trên Windows và đối chiếu tương thích 100% với `agent/sync.py` (Huy) & `agent/tray/` (Tuấn) |

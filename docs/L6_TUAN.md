# Bàn giao L6 của Tuấn — 26/11/2026

## Tình trạng và phạm vi

Nhánh ban đầu `c/l4-l5`; đã giữ dòng Floorplan chưa commit trong AI_USAGE và trạng thái xóa file khóa tạm Word. Không commit/push/merge/chuyển nhánh. Chỉ thêm script/test, kết quả và tài liệu Tuấn, cập nhật README. Không sửa Dashboard, Agent, sync, Server, common, data, CONTRACT.

**Đã hoàn thiện phần có thể làm độc lập:** công cụ M4, kiểm thử công cụ, kiểm kê/chạy hồi quy, 5 kịch bản tích hợp, demo fixture tái lập, README, nội dung M4/kiểm thử cho báo cáo và kịch bản video. **Chưa hoàn tất bằng chứng L6 toàn hệ thống:** chưa có M4 thật, 0/5 tích hợp thật, chưa cài VM sạch có bấm giờ, chưa quay video, chưa có nguồn M1–M3/M5–M6 để ghép hồ sơ cuối.

## Code và chứng cứ đã làm

| File/nhóm | Vai trò |
|---|---|
| [measure_m4.py](../tests/measure_m4.py) | CLI resources/dns/flow; ≥30 mẫu; không ghi đè output; lỗi có dòng riêng |
| [m4_support.py](../tests/m4_support.py) | CPU theo lõi, percentile nearest-rank, PID reuse, manifest/CSV flush |
| [m4_flow.py](../tests/m4_flow.py), [template](../tests/lab_driver_template.py) | Adapter bấm UI thật + observer thiết bị; từ chối ACK HTTP/sai trial/target/baseline đã áp dụng |
| [test_m4.py](../tests/test_m4.py) | 13 ca giả kiểm công thức, lỗi, phần trăm, pipeline bộ đo; không chứng minh hiệu năng OGK |
| [run_l6.py](../tests/run_l6.py) | Chạy pytest/Node, lưu raw/JUnit/TAP/version/commit/git status/summary |
| [requirements-l6.txt](../tests/requirements-l6.txt) | Công cụ test/M4, không thay dependency sản phẩm |
| [demo_server.mjs](../tests/demo_server.mjs), [smoke test](../tests/test_l6_demo.mjs) | Mock loopback có banner, UTF-8, CSRF minh họa, data RAM, không lệnh OS/forward |
| [README](../README.md) | Lệnh đã kiểm tra và kế hoạch 15 phút có ghi phần chưa kiểm chứng |
| [M4](M4_TUAN.md), [tích hợp](L6_INTEGRATION.md), [video](DEMO_SCRIPT.md) | Quy trình đo, 5 kịch bản, kịch bản quay 6:30 |

Kết quả ngày chạy: [summary](results/l6-2026-11-26/summary.json), [pytest raw](results/l6-2026-11-26/pytest.txt), [JUnit](results/l6-2026-11-26/pytest.xml), [Node TAP](results/l6-2026-11-26/node.tap). **46 pytest /34 hàm test riêng, 33 Node, tất cả qua.** Bỏ test công cụ và wrapper trùng vẫn còn 23 hàm Python logic riêng, đạt ≥15. Không đánh đồng 79 ca chạy với 79 bài tích hợp.

Thời gian pytest báo 0.23s/46 ca là thời gian chạy test trên máy hiện tại, **không phải CPU/DNS/lock latency**. Môi trường: Windows build 26200, AMD64, Python 3.10.11, Node 24.11.1; pytest 9.2.0, psutil 7.2.2, Black 26.10.1, Ruff 0.17.6. Không suy từ đây rằng Python 3.11 đã được chứng nhận. Black/Ruff chỉ kiểm file Python L6 mới, không sửa style phần người khác.

## Luồng đã nối được và cần phối hợp

| File/vùng | Triệu chứng/thiếu | Người phối hợp |
|---|---|---|
| [server/](../server/) chỉ `.gitkeep` | Chưa có auth/enroll/policy/heartbeat/WS/events/report/requests thực; không có app Uvicorn để chạy | Huy |
| `agent/sync.py` và `common/policy_sign.py` chưa tồn tại | Chưa refresh/sync/verify HMAC, batch/offline/idempotency | Huy |
| `agent/service.py`, timekeeper/appctl/dnsproxy/platform_win chưa tồn tại | Không có PID Agent/DNS Proxy hoặc applied-state/OS observer | Dương |
| [CONTRACT](CONTRACT.md) mục 5 | Chưa định nghĩa idle upload, heartbeat hiện diện Tray, ACK command/applied policy | Huy chốt, Dương cung cấp observer; Tuấn nối trong test adapter |
| [integration.mjs](../dashboard/integration.mjs) | decodeReport/decodeRequests/encodeResponse đang chủ động throw; báo cáo/phản hồi chỉ chạy fixture | Huy chốt JSON; Tuấn nối sau |
| [controls.mjs](../dashboard/controls.mjs) | POST thành công chỉ là nhận, chưa có dữ liệu xác nhận thực thi | Huy + Dương |
| [Tray L3](../agent/tray/__main__.py), [l3.py](../agent/tray/l3.py) | Đo idle chưa gửi; mất icon chỉ tự dừng Tray; quota cần last_block đúng lý do/người đặt | Huy/Dương chốt local API/lifecycle, Tuấn ghép |
| [README](../README.md) | Bootstrap VM sạch 3.11 và cài đầy đủ trong 15 phút chưa thử | Cả nhóm khi Server/Agent đã sẵn sàng |

Chưa có luồng nào được xác nhận chạy xuyên Dashboard–Server–Agent thật trong checkout này. Đường UI → fixture loopback và test logic đã kiểm; không dùng fixture để tuyên bố Server/Agent đã nối.

## Tổng hợp nguồn báo cáo M1–M6

| Mục | Nguồn hiện có | Trạng thái đưa vào báo cáo cuối |
|---|---|---|
| M1 gói tin/Wireshark — Dương | Chỉ yêu cầu trong CHIA_VIEC | Chờ topology và capture VM thật |
| M2 so sánh phương án chặn — Dương | Chưa có bản viết | Chờ bảng và lý do lựa chọn |
| M3 bypass — Dương | Chưa có kết quả ≥7 phép thử | Chờ bằng chứng/thừa nhận giới hạn |
| M4 — Tuấn | M4_TUAN, CLI/test, trạng thái not_run | Có phương pháp, chưa có số đo |
| M5 chịu lỗi — Huy | Chưa có kết quả mất mạng/server sập/Agent bị kill | Chờ thí nghiệm và nguồn báo cáo |
| M6 đồng bộ thời gian — Huy | Chưa có giải thích/đo monotonic đối chiếu server_ts | Chờ cơ chế và bằng chứng đồng bộ |
| Quyền riêng tư/test/demo — Tuấn | PRIVACY, L2/L3/L4–L5, L6_INTEGRATION, DEMO_SCRIPT | Có nội dung nguồn; phân biệt thực tế và yêu cầu |

Không tạo BaoCao.docx 20–30 trang/BaoCaoKyThuatMang.pdf chứa phần Huy/Dương chưa cung cấp. Khi có nguồn, ghép M1→M6, thêm số liệu/raw/build, đối chiếu quyền riêng tư, render kiểm tra trước xuất. Kịch bản video đã có, footage/video.mp4 **chưa quay**.

## Đoạn thuyết trình M4

“Với một truy vấn DNS, em ghi mốc đồng hồ đơn điệu trước khi gửi A/IN và sau khi nhận, kiểm tra transaction ID và câu hỏi. Hiệu hai mốc là độ trễ client quan sát, có cả socket/parse. Em dùng cùng miền fixture, đo trực tiếp resolver đối chứng và qua DNS Proxy, luân phiên thứ tự, mỗi nhóm ít nhất 30 mẫu. Sắp số liệu tăng dần thì với n=30, p95 là mẫu thứ 29. Timeout/lỗi được ghi riêng, không giả thành 0. Với lệnh khóa, điểm cuối phải là bằng chứng OS đã khóa; HTTP nhận yêu cầu chưa đủ.”

## Luồng dữ liệu thay đổi

1. Script M4 chỉ đọc PID/fixture DNS/observer lab; ghi CSV và metadata cục bộ, không gửi dữ liệu tới bên thứ ba.
2. Test/demo dùng dữ liệu tổng hợp, không thay payload/schema/endpoints hoặc source sản phẩm; không khóa/xóa trên thiết bị thật.
3. Evidence test → docs/results → nội dung báo cáo; M4 thật/integration chưa chạy được giữ trạng thái rõ ràng, không trộn với pass của mock.

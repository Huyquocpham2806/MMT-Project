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

| File/vùng | Trạng thái / việc còn cần phối hợp | Người phối hợp |
|---|---|---|
| [server/](../server/) trên nhánh `c/l6` chỉ `.gitkeep` | Mã Server nằm trên nhánh `origin/b/l0-l1-mvp`, chờ Huy review & merge cùng `a/timekeeper` và `c/l6` vào `main` | Huy |
| `agent/sync.py` và `common/policy_sign.py` | Nằm trên nhánh `origin/b/l0-l1-mvp` (Huy cần hoàn tất vá F-09, F-10, F-11, F-12, F-15, F-17 và mount `dashboard/`) | Huy |
| `agent/service.py`, timekeeper/appctl/dnsproxy/platform_win | Đã hoàn thiện trên nhánh `origin/a/timekeeper` (PR #2), chờ merge vào `main` để chạy chung với Tray và Dashboard | Dương + Huy |
| [integration.mjs](../dashboard/integration.mjs), [api.mjs](../dashboard/api.mjs), [app.js](../dashboard/app.js) | **Đã hoàn thiện trên `c/l6` (20/12/2026):** nối `decodeChildren`, `decodeDevices`, `decodeAudit`, `decodeReport`, `decodeRequests`, `encodeResponse` khớp CONTRACT v1.0; đồng bộ `csrf_token` từ `/auth/login` và `/auth/me` trong bộ nhớ JS; thêm `display_name` + mật khẩu ≥ 10 ký tự khi đăng ký | Tuấn (đã xong) ↔ Huy kiểm chứng khi merge |
| [reports.mjs](../dashboard/reports.mjs), [policy.mjs](../dashboard/policy.mjs), [controls.mjs](../dashboard/controls.mjs) | **Đã vá F-13 trên `c/l6` (20/12/2026):** tách hẳn màn hình trẻ bằng `createChildApi` (chỉ `GET /child-view/`, `credentials: 'omit'`, mã xem chỉ-đọc lưu bộ nhớ JS, từ chối `?token=`), thêm form nhập mã chỉ-đọc và cảnh báo đăng xuất phụ huynh; chờ Huy cấp endpoint phát hành read-only child token phía Server | Tuấn (đã xong phần C) ↔ Huy (phần B) |
| [Tray L3/L5](../agent/tray/__main__.py), [l3.py](../agent/tray/l3.py), [l5.py](../agent/tray/l5.py) | **Đã hoàn thiện trên `c/l6` (20/12/2026):** gửi `POST /idle` (`{"idle_sec": <float>}`) kèm `X-OGK-Local-Token` + `Authorization: Bearer` mỗi chu kỳ poll; nút quyền riêng tư đọc `GET /transparency` hiển thị `today_summary` trực tiếp (có fallback offline) | Tuấn (đã xong) ↔ Dương kiểm chứng khi merge |
| [README](../README.md) | **Đã bổ sung hướng dẫn gia cố F-04/F-05/F-06/F-16** (`C:\Program Files\OGK`, ACL, `python -I`, Standard User, BIOS/BitLocker, khóa Proxy `HKCU`, tắt DoH trình duyệt, Firewall); chưa bấm giờ cài đặt thật trên VM sạch Python 3.11 | Cả nhóm sau khi merge vào `main` |

## Cập nhật khắc phục sau Kiểm định An ninh (20/12/2026)

- Thực hiện đầy đủ phần việc Khối C có thể làm độc lập trên nhánh `c/l6` theo `SECURITY_AUDIT.md` và `TODO_HUY_TUAN.md` (mục 2.1, 2.2 F-13 và phần tài liệu gia cố mục 2.3), không sửa file ngoài vùng sở hữu của Tuấn.
- Kết quả hồi quy mới: **49/49 pytest** (+3 ca kiểm `POST /idle`, `poll_once`, `GET /transparency` & `format_transparency`) và **38/38 Node** (+5 ca kiểm CONTRACT v1.0 envelopes, `csrf_token` qua `/auth/login` & `/auth/me`, `decodeReport`/`decodeRequests`/`encodeResponse`, và tách quyền chỉ-đọc F-13 `createChildApi`).
- Các hạng mục mục 2.3 vẫn cần hoàn tất sau khi merge đủ 3 nhánh vào `main`: chạy 5 kịch bản tích hợp thật (IT01–IT05), đo DNS thật bằng `tests/check_domains.py`, đo M4 thật (≥ 30 mẫu/nhóm), cài thử VM Windows sạch ≤ 15 phút có bấm giờ, tổng hợp `docs/BaoCao.docx` + `docs/BaoCaoKyThuatMang.pdf` (đủ M1–M6, gồm đầy đủ các đường vòng thực nghiệm & giới hạn kỹ thuật được chấp nhận của M3: IPv6/DoH Bootstrap, Proxy `HKCU`/VPN Extension/TLS ECH, Safe Mode, USB Live Boot, đánh đổi `fail_open_limited`), và quay `/demo/video.mp4`.

Chưa có luồng nào được xác nhận chạy xuyên Dashboard–Server–Agent thật trong checkout `c/l6` này. Đường UI → fixture loopback CONTRACT v1.0 và test logic đã kiểm; không dùng fixture để tuyên bố Server/Agent đã nối thật.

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

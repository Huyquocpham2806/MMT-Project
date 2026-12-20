# L6 — Năm kịch bản tích hợp và kiểm kê test

## Cách phân loại bằng chứng

**Unit/component**: Python/Node test mock HTTP, Win32, DOM hoặc thời gian giả; chạy tự động trong repo. **Demo giả lập**: UI thật gọi fixture loopback, không có Agent. **Tích hợp toàn hệ thống**: Dashboard + Server + Agent/Tray thật trên VM/thiết bị thử nghiệm, đúng xác thực và luật. Chỉ loại cuối chứng minh các luồng dưới đây.

Ngày 26/11/2026: **0/5 kịch bản toàn hệ thống đã chạy**. Không biến “chưa chạy” thành pass/skip giả của pytest. Không viết bản HMAC/queue/Service giả để thay thế test sản phẩm chưa tồn tại. Mỗi lần thực hiện, thêm ngày, build, snapshot, người chạy, actual, pass/fail và đường dẫn evidence vào mục tương ứng; giữ các lần fail.

## Bộ test đã chạy

| File | Ca chạy | Phạm vi |
|---|---:|---|
| [test_dashboard_ping.mjs](../tests/test_dashboard_ping.mjs) | 2 | Ping thành công/lỗi |
| [test_dashboard_l1.mjs](../tests/test_dashboard_l1.mjs) | 5 | Chart local, đăng nhập/hồ sơ/ghép đôi, trạng thái/đã gỡ, hết mã, envelope CONTRACT v1.0 + CSRF từ `/auth/login`/`/auth/me` |
| [test_dashboard_l2.mjs](../tests/test_dashboard_l2.mjs) | 11 | Lịch/payload/input/CSV/audit/CSRF (`/auth/me`)/CONTRACT v1.0/tách quyền child-view F-13 (reject `?token=`, `credentials: 'omit'`) |
| [test_dashboard_l4.mjs](../tests/test_dashboard_l4.mjs) | 10 | Báo cáo CONTRACT v1.0 (lượt domain), xóa hai bước, stale response, `syncCsrf`, tách quyền `createChildApi` F-13 |
| [test_dashboard_l5.mjs](../tests/test_dashboard_l5.mjs) | 9 | Lệnh, phản hồi CONTRACT v1.0 (`decision`/`minutes`/`reply`), lọc `pending` & `screen_time`, lỗi, chống lặp, CSRF, dữ liệu sai |
| [test_l6_demo.mjs](../tests/test_l6_demo.mjs) | 1 | HTTP loopback thật tới fixture CONTRACT v1.0 dùng `integration.mjs` sản phẩm; không gọi Agent |
| [test_tray.py](../tests/test_tray.py) | 2 | Gate icon hiện/ẩn |
| [test_tray_l3.py](../tests/test_tray_l3.py) | 14 | Idle/lock bằng mock, gửi `POST /idle` & `poll_once`, `GET /transparency`, cảnh báo/ân hạn, giải thích, client |
| [test_tray_l5.py](../tests/test_tray_l5.py) | 15 | Request payload, token (`Bearer` + `X-OGK-Local-Token`), lỗi gửi (có tham số hóa) |
| [test_check_domains.py](../tests/test_check_domains.py) | 5 | Parse DNS/timeout/đối chứng bằng mock |
| [test_m4.py](../tests/test_m4.py) | 13 | Công cụ đo bằng dữ liệu tổng hợp, không phải số đo hiệu năng |

**Tổng (20/12/2026): 38 Node + 49 pytest, 0 fail/skip.** Pytest có 37 hàm riêng sau gộp tham số, trong đó 10 hàm M4 và 1 wrapper chạy lại gate tray. Ngay khi bỏ M4 và wrapper vẫn còn **26 hàm Python logic sản phẩm/test DNS**, vượt tối thiểu 15; không cần dựa vào số ca tham số để đạt mốc. Điều này không thay thế unit test còn thiếu của phần Server/Agent hoặc 5 bài tích hợp thật sau khi merge cả 3 nhánh.

Lệnh và output thô: [README](../README.md), [summary](results/l6-2026-11-26/summary.json), [pytest](results/l6-2026-11-26/pytest.txt), [JUnit](results/l6-2026-11-26/pytest.xml), [Node TAP](results/l6-2026-11-26/node.tap). Cấu hình thực: Python 3.10.11, Node 24.11.1, Windows build 26200; chưa chạy Python 3.11/VM sạch.

## IT01 — Ghép đôi và nhận luật

**Điều kiện:** Huy có auth/children/enroll/heartbeat/policy + HMAC, Dương có Service/cache/enforce, Tray hiện; tài khoản demo và VM Standard User; token cấp runtime, không hardcode. Đồng hồ UTC/múi giờ rõ, network hoạt động.

**Bước:**
1. Phụ huynh đăng nhập, tạo hồ sơ và mã 8 ký tự. Kiểm mã hiển thị/hết hạn 10 phút.
2. Nhập mã vào Agent VM. Kiểm thiết bị được gắn đúng trẻ, audit đồng ý và token; không chụp token vào evidence.
3. Đặt policy fixture an toàn (cổng trường/111 miễn chặn), lưu; ghi version được Huy cấp.
4. Agent heartbeat thấy version mới → GET policy → verify → thực thi. Quan sát version **đã áp dụng** và một hành vi fixture, không chỉ cache tải về.
5. Nhập lại mã đã dùng và mã hết hạn ở VM khác: phải bị từ chối, không tạo thiết bị mới.

**Mong đợi:** đúng child/device, audit, mã dùng một lần, policy hợp lệ mới áp dụng trong ≤60s. **Thực tế:** chưa chạy, thiếu Server/sync/lõi Agent/HMAC. Bằng chứng hiện có chỉ test UI L1/L2, không chứng minh enrollment thật. Phối hợp **Huy + Dương**, Tuấn vận hành Dashboard/biên bản.

## IT02 — Khóa khẩn trong 5 giây

**Điều kiện:** VM/thiết bị test, đang mở khóa, không có quota/lịch sắp khóa; Service/WS/Tray hoạt động, observer OS của Dương xác nhận đúng session, driver test đã ghép. Không dùng máy học/làm việc thật.

**Bước:**
1. Xác nhận baseline unlocked, chọn đúng child/VM trên Dashboard.
2. Bắt đầu M4 flow lock, bấm nút thật Khóa ngay. Controller ghi t0 trước click.
3. Ghi HTTP nhận lệnh riêng; tiếp tục chờ Server WS → Agent → Tray → OS session thật locked.
4. Nhận observer tương ứng trial/target; ghi t1 và evidence. Người kiểm thử tự mở khóa VM, đặt baseline lại. M4 lặp ít nhất 30 mẫu, không tự bypass mật khẩu.

**Mong đợi:** mỗi mẫu hợp lệ ≤5000ms theo cận trên quan sát, không dùng HTTP làm điểm kết thúc; không chặn chức năng khẩn cấp của OS. **Thực tế:** chưa chạy, chưa có WS/observer/lõi Agent. `test_dashboard_l5` chỉ chứng minh payload/UI nhận; `test_tray_l3` chỉ mock lời gọi Windows. Phối hợp **Huy: WS/ACK; Dương: OS observer/thực thi**. Phương pháp sai số: [M4](M4_TUAN.md).

## IT03 — Quota 3 phút và ân hạn 60 giây

**Điều kiện:** ngày test mới hoặc reset **dữ liệu fixture** theo quy trình Dương, quota=3 phút, schedule đang cho phép, không idle/khóa; policy đúng người đặt và lý do; đồng hồ monotonic/observer Windows. Chỉ VM test.

**Bước:**
1. Lưu luật và chờ xác nhận **thực thi**, bắt đầu phiên dùng liên tục 180 giây; ghi used_sec baseline.
2. Giữ tương tác bình thường để không idle >5 phút, theo dõi remaining_min/cảnh báo.
3. Tại hết quota, xác nhận popup lý do/người đặt luật và 60 giây lưu bài; sau ân hạn mới kiểm OS locked.
4. Chạy bổ sung: cộng giờ khi đang ân hạn phải hủy khóa theo luật mới; kiểm idle/khóa phiên không cộng used_sec theo timekeeper của Dương.

**Mong đợi:** dùng thực khoảng 180 giây +60 giây ân hạn rồi khóa, không hiểu nhầm khóa ngay giây 180. Sai số mục tiêu timekeeper ±30s/giờ theo phân công; với thử ngắn ghi sai số thực, nhóm chốt tolerance (không tự tuyên bố chuẩn 3 phút). Cảnh báo phù hợp khi bắt đầu chỉ có 3 phút, không cần đủ các mốc 10/5 đã qua.

**Thực tế:** chưa chạy. Unit Countdown đã qua với thời gian giả, chưa chứng minh timekeeper/idle upload. CONTRACT chưa có idle/heartbeat tray, cần **Huy chốt; Dương nối quota/trạng thái; Tuấn ghép UI**. Thiếu last_block đúng ngữ cảnh làm Tray chưa khóa; không tự giả người đặt luật.

## IT04 — Mất mạng, đệm và gửi lại không nhân đôi

**Điều kiện:** Server DB test, queue SQLite test của Agent/sync, truy vấn DB/evidence read-only do Huy cung cấp, một child/device riêng; chỉ 7 trường sự kiện + idempotency metadata; miền fixture an toàn. Đã chốt offline mode; không kéo dài quá giới hạn chưa quyết định.

**Bước:**
1. Ghi tổng thời lượng/số event/khóa idempotency baseline bằng dữ liệu giả hợp lệ.
2. Ngắt đường VM → Server ở mạng lab (không ngắt loopback Tray). Dùng app an toàn thêm 60s, kiểm event nằm queue và policy cache vẫn áp dụng.
3. Nối lại, chờ flush; đối chiếu queue acknowledged và Server nhận đúng mỗi event một lần.
4. Dùng fault injection test để Server commit batch rồi làm mất HTTP response; cho Agent retry cùng idempotency_key, đối chiếu DB/tổng báo cáo lần hai không tăng.
5. Kiểm metadata không lọt ra UI; không có URL đầy đủ/window title/keystroke/ảnh.

**Mong đợi:** không mất/trùng thời lượng, unique idempotency, queue xóa chỉ sau ACK đúng. **Thực tế:** chưa chạy; chưa có queue/sync/DB. Không có test mock của Tuấn thay thế điều này. Phối hợp **Huy: DB/idempotency/sync; Dương: event/timekeeper/offline; Tuấn: UI/đối chiếu**.

## IT05 — Policy HMAC bị sửa phải bị từ chối

**Điều kiện:** common/policy_sign và pipeline thật của Huy, khóa thiết bị test lấy từ môi trường/DPAPI; VM đã áp dụng policy hợp lệ A. Ghi version/enforce baseline và nội dung fixture không nhạy cảm.

**Bước:**
1. Tải policy B có chữ ký hợp lệ bằng test hook của Huy, giữ bản gốc trong lab.
2. Sửa đúng một giá trị không đổi tính hợp lệ JSON (ví dụ quota 90→91), **giữ nguyên HMAC**; giao policy này qua đường sync test thật, không sửa file production.
3. Kiểm log từ chối, applied version/hành vi vẫn là A; cache hợp lệ không bị thay. Không chỉ gọi hàm verify đơn lẻ rồi coi pipeline đã qua.
4. Gửi lại B chưa sửa: verify thành công và thực thi đúng, chứng minh bài test không fail chỉ do mất mạng hoặc JSON lỗi.

**Mong đợi:** sai chữ ký không được áp dụng; policy gốc đúng được nhận. **Thực tế:** chưa chạy, common/HMAC/sync chưa có. Không tạo một hàm HMAC mới trong tests rồi tuyên bố đã kiểm code của Huy. Phối hợp **Huy: signer/verifier/fixture injection; Dương: applied-state evidence**.

## Mẫu biên bản mỗi lần chạy thật

`ITxx / thời điểm UTC / build + snapshot / người chạy / cấu hình fixture / bước đã làm / expected / actual / pass-fail-blocked / raw evidence / lỗi và chủ vùng`. Mật khẩu/token không nằm trong biên bản. Không ghi ảnh màn hình như event; nếu quay video demo thì chỉ VM chứa dữ liệu mẫu và được nhóm chủ động quay.

# M4 — Hiệu năng và độ trễ, phần Tuấn

## Trạng thái

**Chưa chạy OGK thật.** Ngày 26/11/2026 checkout chưa có Server, lõi Agent/DNS, sync hoặc observer thực thi. Không có PID Agent hợp lệ. Bộ đo có unit test bằng số liệu tổng hợp giả trong thư mục tạm; không lấy chúng làm kết quả M4. [Trạng thái máy đọc được](results/M4_STATUS.json).

| Nhóm | Mẫu thật | Kết quả |
|---|---:|---|
| CPU/RAM — rảnh | 0 | Chưa chạy |
| CPU/RAM — tải cao | 0 | Chưa chạy |
| DNS — không qua Agent | 0 | Chưa chạy |
| DNS — qua Agent | 0 | Chưa chạy |
| Lưu luật → áp dụng | 0 | Chưa chạy |
| Khóa ngay → phiên trẻ khóa | 0 | Chưa chạy |

## Output và cách đọc

[measure_m4.py](../tests/measure_m4.py) yêu cầu ≥30 mẫu/nhóm, output là thư mục mới. Không ghi đè bằng chứng. CPU cần psutil. Lỗi không đổi thành 0 hoặc tính vào percentile thành công.

- `manifest.json`: UTC bắt đầu/kết thúc, status, OS/build/kiến trúc, Python/package versions, tham số; CPU thêm lõi/RAM/PID; flow thêm SHA-256 adapter.
- `samples.csv`: từng mẫu kể cả lỗi, flush ngay; Ctrl+C giữ mẫu và manifest `incomplete`.
- `summary.json`: attempted/valid/failed/enough_samples/p50/p95/maximum; không dựng thành công cho đợt chưa đủ.
- Người đo bổ sung `run-notes.md` cạnh output: mã build/snapshot VM, cấu hình CPU/RAM VM, nguồn điện, dịch vụ nền, phiên thử nghiệm, policy/version, topology/upstream, cache, workload/tốc độ và những thay đổi giữa các lượt. Dùng bí danh, không ghi token hoặc dữ liệu riêng tư.

Percentile **nearest rank**: sắp tăng, lấy thứ `ceil(p × n)` từ 1. Với 30 mẫu: p50 thứ 15, p95 thứ 29. 29 mẫu hợp lệ chưa đủ; giữ đợt lỗi và đo lại một đợt ≥30, không bỏ lỗi để đẹp số. 30 mẫu cho p95 còn thô, tăng 100+ nếu có điều kiện. Exit 0 khi đủ mẫu và không lỗi; flow còn phải đạt ngưỡng. Exit 1 thiếu mẫu/lỗi/vượt ngưỡng, 2 khi không khởi chạy được.

Đây là số liệu **lab**, không phải event OGK: không gửi `/events`, không thay 7 trường, không đọc URL/nội dung/phím/ảnh màn hình. Đồng hồ đo elapsed là monotonic, UTC chỉ đánh dấu thời điểm.

## CPU/RAM

Lấy PID Service, Tray, worker từ Dương/Task Manager trên VM; mỗi PID một lần. Chỉ đọc PID được chọn, không quét lịch sử trẻ. `create_time` phát hiện PID reuse; PID chết/lỗi quyền dừng, giữ dòng lỗi và không cộng thiếu process.

Rảnh: cùng snapshot ổn định, không cập nhật nền, phiên trẻ mở khóa, không workload test; warmup 5 giây rồi 30 mẫu cách nhau 1 giây. Đây là Agent rảnh, không nhất thiết Windows idle >5 phút.

```powershell
# Thay 1234/5678 bằng PID thật của các thành phần Agent trong VM.
.\.venv\Scripts\python.exe tests/measure_m4.py resources --pid 1234 --pid 5678 --scenario idle --samples 30 --interval 1 --warmup 5 --lab vm01 --workload idle-v1 --out docs/results/m4-idle-run01
.\.venv\Scripts\python.exe tests/measure_m4.py resources --pid 1234 --pid 5678 --scenario high --samples 30 --interval 1 --warmup 5 --lab vm01 --workload high-v1 --out docs/results/m4-high-run01
```

Tải cao: quota đủ dài, cùng snapshot/PID; phối hợp Dương mở/đóng ứng dụng an toàn và sinh DNS fixture với tốc độ cố định trong ≥60 giây. Ghi đúng công cụ/tốc độ thực và bắt đầu đo sau khi ổn định. Script không sinh tải; không gắn nhãn high nếu workload chưa chạy.

`cpu_one_core_pct = tổng delta CPU user+system / thời gian snapshot thực tế ×100`, có thể >100 đa lõi. Chia số logical CPU ra `cpu_machine_pct`. Không dùng số 0 giả của lần priming. RSS là tổng PID, có thể đếm trùng trang chia sẻ; không gọi là unique working set. Chia `rss_bytes/1048576` để có MiB. Chưa có ngưỡng CPU/RAM trong CONTRACT, không tự đặt KPI đạt/trượt.

## DNS có/không qua Agent

Tái dùng `query()` ở [check_domains.py](../tests/check_domains.py), UDP IPv4 A/IN, kiểm transaction/question, timeout 2 giây; không coi SERVFAIL/truncated là thành công. Đây là độ trễ, khác test độ chính xác chặn L3.

Dương chuẩn bị Proxy loopback:53 và đối chứng không lọc loopback:5353 dùng cùng nguồn/upstream. Fixture `example.test` có A hợp lệ (ví dụ 192.0.2.10), không dựa NXDOMAIN tự nhiên. “Không qua Agent” là query thẳng đối chứng, không chứng minh Agent đã được gỡ; muốn đo máy không cài Agent phải A/B snapshot riêng và ghi rõ.

```powershell
.\.venv\Scripts\python.exe tests/measure_m4.py dns --domain example.test --baseline-port 5353 --agent-port 53 --expect-agent allow --cache warm --warmup 3 --samples 30 --interval 0.1 --lab vm01 --workload dns-allow-v1 --out docs/results/m4-dns-allow-run01
```

Mỗi miền có 30 baseline +30 proxy, thứ tự đảo xen kẽ; warmup ngoài 30. `--expect-agent blocked` đo chặn riêng, không gộp percentile allow/block. Baseline phải allow. Lỗi/khác kỳ vọng ghi CSV; timeout không tính là chặn thành công. Chỉ nhận `.test`/`.example`, không nhận URL.

Đo trước query đến sau validate, gồm socket/parse, là độ trễ client quan sát. Cache `warm` hoặc `uncontrolled`; không flush/thay DNS OS, không gọi là cold cache. Dương phải bổ sung quy trình reset cache giữa mẫu nếu cần bài cold-cache. Bộ đo chỉ gửi loopback, resolver fixture cần không forward ra bên thứ ba.

## Từ bấm nút đến thiết bị áp dụng

Chỉ VM/thiết bị thử nghiệm, kể cả đổi policy có thể khóa. **Chưa có adapter thật.** [Template](../tests/lab_driver_template.py) cố ý dừng, không trả ACK giả. Tuấn ghép adapter test sau khi Huy/Dương cung cấp observer, không sửa giao thức sản phẩm.

Hợp đồng nội bộ [FlowDriver](../tests/m4_flow.py):

1. `prepare(kind, trial)`: chọn đúng VM, chuẩn bị form/selector và baseline chưa áp dụng; policy có version/target mới; lock mở khóa thủ công trước mỗi lần, không lưu mật khẩu. Trả nhãn target duy nhất.
2. `click(kind, trial, target)`: bấm thật `#save` hoặc `#lock-now` trên Dashboard có session/CSRF; không thay bằng HTTP POST. Có thể dùng Playwright trong lab; không sửa JS sản phẩm.
3. `observe(...)`: baseline `{"applied": false}` hoặc DTO test `{"applied": true, "kind": "policy_enforced"|"os_session_locked", "trial": "...", "target": "...", "evidence": "obs-001"}`. Đây **không phải endpoint/JSON mới của OGK**. Evidence là nhãn trỏ bằng chứng đã ẩn dữ liệu riêng tư, không chứa token/path. Observer phải xác thực nguồn và thiết bị; ACK sai trial/target bị bỏ qua.
4. Policy: version đang được bộ thực thi dùng và có kiểm hành vi fixture; tải cache/HMAC verify chưa đủ. Lock: OS session của VM thật sự chuyển locked; không chỉ return LockWorkStation/HTTP 202. Loại bỏ nguồn khóa quota/lịch cạnh tranh.
5. `close()`: giải phóng handle test, không thay máy khác. Callback phải có timeout riêng: deadline ngoài không ngắt được hàm adapter bị treo.

```powershell
# Chỉ khi tests/lab_driver.py đã được nhóm ghép vào VM.
.\.venv\Scripts\python.exe tests/measure_m4.py flow --adapter tests/lab_driver.py --kind policy --samples 30 --timeout 90 --poll 0.1 --lab vm01 --workload policy-v1 --lab-confirmed --out docs/results/m4-policy-run01
.\.venv\Scripts\python.exe tests/measure_m4.py flow --adapter tests/lab_driver.py --kind lock --samples 30 --timeout 10 --poll 0.1 --lab vm01 --workload lock-v1 --lab-confirmed --out docs/results/m4-lock-run01
```

Một controller đo t0 trước click và t1 lúc nhận evidence; elapsed là **cận trên quan sát** gồm trễ tự động hóa/polling/observer, không giả timestamp DOM chính xác. Lưu `start_mono_ns`, `dispatch_return_mono_ns`, `end_mono_ns`, `elapsed_ms`, `dispatch_ms`. Không trừ dispatch vì thực thi có thể xảy ra trước click trả về. Poll 100ms vẫn có mạng/thời gian observer; không khẳng định sai số chỉ ±100ms. Không trừ UTC giữa hai máy chưa đồng bộ.

Ngưỡng lock ≤5000ms, policy ≤60000ms. `within_threshold` chỉ true nếu đủ 30, không lỗi và **max** trong ngưỡng; p95 đạt không bảo đảm mọi mẫu đạt. Nếu cận trên vượt ngưỡng: chưa chứng minh đạt, cần phân tích dispatch/observer, không tự quy tất cả trễ cho Agent. Lỗi/timeout dừng để khôi phục baseline; giữ đợt chưa đủ.

## Đoạn đưa vào báo cáo

“Bộ đo dùng đồng hồ đơn điệu, CSV mẫu thô và manifest môi trường; mỗi nhóm ≥30 mẫu hợp lệ, percentile nearest-rank và lỗi đếm riêng. Công cụ có unit test CPU, PID reuse, percentile, timeout và ACK sai. Checkout chưa có Server/Agent chạy chung nên chưa có kết quả M4 thật; không suy diễn từ HTTP/mock.”

Khi có số: bổ sung CPU/RSS idle/high; DNS p50/p95/max/lỗi từng mode/allow/block; policy/lock p50/p95/max/ngưỡng; link raw/build/run-notes. Không điền 0 thay “chưa chạy”.

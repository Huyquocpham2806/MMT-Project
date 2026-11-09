# CONTRACT – Hợp đồng giữa Agent / Server / Dashboard (v0.1, nhóm trưởng sở hữu)

> Đóng băng ngày 2. Sau đó đổi gì phải báo cả nhóm + tăng phiên bản ở đây.

## 1. Vòng đời
enroll → token → heartbeat 60s → (lệch policy_version → GET policy) → enforce → events → report.
Lệnh khẩn (khóa/mở/+15 phút) đi qua WebSocket `/ws/agent` (<5s).

## 2. Endpoint

### Phụ huynh (cookie session HttpOnly, CSRF token cho thao tác ghi)
| Method | Path | Mô tả |
|---|---|---|
| POST | `/auth/register`, `/auth/login`, `/auth/logout` | Argon2id, khóa 15' sau 5 lần sai |
| POST | `/children` / GET `/children` | Tạo/liệt kê trẻ của phụ huynh |
| POST | `/enroll/code` | Tạo mã ghép 8 ký tự, hạn 10 phút, gắn `child_id` |
| GET | `/devices` / DELETE `/devices/{id}` | Liệt kê / gỡ (thu hồi token) |
| PUT | `/children/{id}/policy` | Lưu policy mới → tăng `policy_version`, ký HMAC, ghi audit |
| POST | `/children/{id}/commands` | body `{ "cmd": "lock"\|"unlock"\|"add_time", "minutes": 15 }` → đẩy qua WS |
| GET | `/children/{id}/reports?range=day\|week` | Tổng hợp cho biểu đồ, top 10 app/domain, số lần bị chặn |
| GET | `/children/{id}/audit` | Nhật ký thay đổi (**trẻ cũng xem được**) |
| GET | `/children/{id}/requests` / POST `/requests/{id}/respond` | Yêu cầu của trẻ + phản hồi |
| DELETE | `/children/{id}/data` | Xóa toàn bộ dữ liệu (server + đẩy lệnh `purge` cho agent) |

### Thiết bị (Bearer access token 15', refresh token)
| Method | Path | Mô tả |
|---|---|---|
| POST | `/enroll` | `{code, fingerprint, hostname}` → `{device_id, access_token, refresh_token, child_id}` |
| POST | `/token/refresh` | |
| POST | `/heartbeat` | `{device_id, policy_version, used_sec_today, state, agent_ts}` → `{policy_version, server_ts, commands:[]}` |
| GET | `/policy` | policy mới nhất đã ký |
| POST | `/events` | `{events:[{idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id}]}` |
| POST | `/requests` | `{kind:"more_time"\|"unblock", subject, note}` (trẻ gửi) |
| WS | `/ws/agent?token=` | Server → agent: `{"cmd":"lock"}`, `{"cmd":"unlock"}`, `{"cmd":"add_time","minutes":15}`, `{"cmd":"purge"}` |

### Màn hình trẻ (đọc, đã ghép đôi với thiết bị)
`GET /child-view/{child_id}/today`, `GET /child-view/{child_id}/audit` – cùng dữ liệu phụ huynh xem, ngôn ngữ đơn giản.

## 3. Policy JSON (server ký, agent verify)
```json
{
  "policy_id": "pol_01",
  "policy_version": 7,
  "child_id": "ch_01",
  "age_group": "6-11",
  "set_by": "Mẹ",
  "set_at": "2026-11-10T08:00:00Z",
  "daily_quota_min": {"weekday": 90, "weekend": 120},
  "schedule": [[1,1,0,"...48 số 0/1 mỗi 30 phút..."], "...7 hàng, thứ 2 → CN..."],
  "warnings_min": [10, 5, 1],
  "grace_sec": 60,
  "app_rules": {
    "mode": "blocklist",
    "items": [{"name": "game.exe", "sha256": "ab12...", "reason": "Trò chơi ngoài giờ"}]
  },
  "domain_rules": {
    "blocked": ["example-games.test"],
    "allowed": ["wikipedia.org"],
    "blocked_categories": ["games", "social", "inappropriate"]
  },
  "safesearch": true,
  "exempt": ["school.example.edu.vn", "111.gov.vn"],
  "offline": {"mode": "fail_closed", "after_days": 3},
  "hmac": "base64(HMAC-SHA256(secret_device, canonical_json_without_hmac))"
}
```
Canonical JSON: `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` bỏ trường `hmac`.

## 4. Event JSON
7 trường: `ts, device_id, child_id, type, subject, duration_sec, policy_id` (+ `idempotency_key` chỉ dùng để chống trùng, không hiển thị).
`subject` = tên app (`chrome.exe`) hoặc tên miền cấp 2 (`youtube.com`), **không phải URL**.

## 5. Agent local API (Service ↔ Tray) – localhost 127.0.0.1:47800 + token cục bộ
- GET `/status` → `{remaining_min, state, next_lock_at, last_block:{subject, reason, set_by}}`
- POST `/request` → chuyển tiếp `POST /requests` lên server
- GET `/transparency` → danh sách "app này ghi nhận gì về em"

## 6. Bảng DB (server)
parents, children, devices(secret_hash, revoked), enroll_codes, policies(version, json, hmac), events, commands, requests, audit_log(who, at, ip, old, new), sessions.
Mọi truy vấn lọc theo `parent_id` ở tầng DB (chống IDOR).

## 7. Quyết định nhóm cần chốt (nhóm trưởng điền)
- [ ] Offline: fail-open hay fail-closed sau N ngày? → đề xuất **fail-open có giới hạn: giữ policy cache, sau 3 ngày vẫn áp quota nhưng không khóa cứng**; lý do: tránh trẻ bị khóa oan nếu mạng gia đình hỏng.
- [ ] Port local API: 47800.
- [ ] Hash thiết bị: secret ngẫu nhiên 32 byte tạo lúc enroll, server lưu băm.

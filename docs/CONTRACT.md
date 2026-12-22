# CONTRACT – Hợp đồng giao tiếp Agent / Server / Dashboard (v1.0 – CHỐT SPRINT 3 TUẦN)

> **Trạng thái:** Đã chốt bởi Nhóm trưởng (Huy) cho lộ trình 3 tuần. Thay đổi endpoint/trường JSON phải báo cả nhóm (Huy · Dương · Tuấn) và tăng phiên bản tài liệu này.

---

## 1. Vòng đời tổng thể (Luồng L0 → L5)
```text
[L0] /ping (Web ↔ Server ↔ Agent)
[L1] /auth/register|login → POST /children → POST /enroll/code (mã 8 ký tự, 10 phút)
     → Agent POST /enroll → nhận device_id + access_token + refresh_token + secret_device
     → Agent POST /heartbeat (mỗi 60s)
[L2] Web PUT /children/{id}/policy → tăng policy_version, ký HMAC-SHA256, ghi audit_log
     → Heartbeat thấy version mới → Agent GET /policy → verify HMAC → áp dụng + cache SQLite
[L3] Agent timekeeper (time.monotonic) + appctl (tên + SHA-256) + dnsproxy (127.0.0.1:53)
     ↔ Tray UI (127.0.0.1:47800 + X-OGK-Local-Token)
[L4] Agent xếp hàng đợi SQLite offline → POST /events (7 trường + idempotency_key)
     → Web GET /children/{id}/reports & /child-view/{id}/today
[L5] Web POST /children/{id}/commands → Server đẩy qua WS /ws/agent (<5s)
     Trẻ POST /requests → Web duyệt POST /requests/{id}/respond
```

---

## 2. API Endpoints

### 2.0. Kiểm tra thông luồng (L0)
| Method | Path | Mô tả |
|---|---|---|
| GET | `/ping` | Trả về `{"status": "ok", "service": "ogk-server", "server_ts": "<UTC ISO-8601>"}` |

### 2.1. Phụ huynh & Quản trị (Cookie `ogk_session` HttpOnly chứa JWT + header `X-CSRF-Token` cho POST/PUT/DELETE)
> Mật khẩu băm **Argon2id** (tối thiểu 10 ký tự). Sai 5 lần khóa 15 phút. Rate-limit theo IP. Phân quyền 3 vai trò: `parent`, `child_view`, `admin`. Mọi truy vấn dữ liệu trẻ/thiết bị đều lọc `WHERE parent_id = current_user.id` (trừ `admin`) để chống IDOR.

| Method | Path | Request / Response chính |
|---|---|---|
| POST | `/auth/register` | `{email, password, display_name}` → `201 {user_id, email, role}` |
| POST | `/auth/login` | `{email, password}` → Set-Cookie `ogk_session` + `{user_id, role, csrf_token}` |
| POST | `/auth/logout` | Yêu cầu `X-CSRF-Token`; thu hồi phiên trên server (`sessions.revoked = true`) + xóa cookie |
| GET | `/auth/me` | `{user_id, email, display_name, role, csrf_token}` |
| POST | `/children` | `{name, age_group?: "6-11"}` → `201 {child_id, name, age_group, created_at}` |
| GET | `/children` | `{children: [{child_id, name, age_group, policy_version, online_devices}]}` |
| POST | `/children/{id}/child-view-token` | Yêu cầu `X-CSRF-Token` → `201 {child_id, child_view_token, expires_at}` (JWT chỉ-đọc `typ="child_view"` cho màn hình trẻ, F-13) |
| POST | `/enroll/code` | `{child_id}` → `201 {code, child_id, expires_at}` (8 ký tự, hạn 10 phút, dùng 1 lần) |
| GET | `/devices` | `{devices: [{device_id, child_id, hostname, online, last_seen_at, policy_version, revoked}]}` |
| DELETE | `/devices/{id}` | Gỡ thiết bị, đặt `revoked=true`, thu hồi toàn bộ token & ghi `audit_log` |
| PUT | `/children/{id}/policy` | Body = Policy JSON (không cần `hmac`/`policy_version`) → tăng `policy_version`, ký HMAC, ghi `audit_log` |
| GET | `/children/{id}/policy` | Trả về policy hiện tại của trẻ |
| POST | `/children/{id}/commands` | `{cmd: "lock"\|"unlock"\|"add_time", minutes?: 15}` → lưu bảng `commands` + đẩy ngay qua WS |
| GET | `/children/{id}/reports?range=day\|week` | `{total_min, by_day, top_apps, top_domains, blocked_count}` |
| GET | `/children/{id}/audit` | `{items: [{id, who, action, at, ip, old_val, new_val}]}` (**trẻ cũng xem được**) |
| GET | `/children/{id}/requests` | `{requests: [{id, child_id, device_id, kind, subject, note, status, created_at, reply}]}` |
| POST | `/requests/{id}/respond` | `{decision: "approved"\|"rejected", minutes?: 15, reply?: "..."}` |
| DELETE | `/children/{id}/data` | Xóa sự kiện/lịch sử của trẻ trên server + đẩy lệnh `purge` qua WS cho agent |

### 2.2. Thiết bị / Agent (Header `Authorization: Bearer <access_token>`)
| Method | Path | Request / Response chính |
|---|---|---|
| POST | `/enroll` | `{code, fingerprint, hostname}` → `{device_id, child_id, access_token, refresh_token, secret_device, policy_version}` |
| POST | `/token/refresh` | `{refresh_token}` → `{access_token, refresh_token}` |
| POST | `/heartbeat` | `{device_id, policy_version, used_sec_today, state, agent_ts}` → `{policy_version, server_ts, clock_skew_sec, commands: [{id, cmd, minutes}]}` |
| GET | `/policy` | Policy JSON mới nhất đã đóng dấu `hmac` theo `secret_device` của thiết bị đang gọi |
| POST | `/events` | `{events: [{idempotency_key, ts, device_id, child_id, type, subject, duration_sec, policy_id}]}` → `{accepted, duplicates}` |
| POST | `/requests` | `{kind: "more_time"\|"unblock", subject, note}` → `201 {request_id, status: "pending"}` |
| WS | `/ws/agent` (Header `Authorization: Bearer <access_token>`) | Server → Agent: `{"id":"...","cmd":"lock"\|"unlock"\|"add_time"\|"purge","minutes":15}` (từ chối `?token=` trên URL — F-12) |

> **Lưu ý `secret_device`:** Lúc `/enroll`, server sinh khóa ngẫu nhiên 32 byte (encode base64url) trả về **1 lần duy nhất** cho Agent lưu bằng DPAPI/ACL. Trên server, khóa này được mã hóa bằng **AES-GCM** (khóa từ biến môi trường `OGK_MASTER_KEY`) khi lưu DB và lưu kèm `secret_hash` (SHA-256) để kiểm tra.

### 2.3. Màn hình minh bạch cho trẻ (`child_view`, Header `Authorization: Bearer <child_view_token | device_access_token>`, không dùng cookie phụ huynh — F-13)
| Method | Path | Mô tả |
|---|---|---|
| GET | `/child-view/{child_id}/today` | Thời gian đã dùng hôm nay, top app/domain cấp 2, số lần bị chặn, ngôn ngữ thân thiện 6–11 tuổi |
| GET | `/child-view/{child_id}/audit` | Nhật ký ai đã đổi luật (đồng bộ với phụ huynh) |

---

## 3. Policy JSON (Server ký HMAC-SHA256, Agent verify trước khi áp dụng)
```json
{
  "policy_id": "pol_01",
  "policy_version": 7,
  "child_id": "ch_01",
  "age_group": "6-11",
  "set_by": "Mẹ",
  "set_at": "2026-11-21T08:00:00Z",
  "daily_quota_min": {"weekday": 90, "weekend": 120},
  "schedule": [[1,1,0], "...7 hàng (Thứ 2 → CN) x 48 ô (mỗi ô 30 phút, 1=cho phép, 0=khóa)..."],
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
  "offline": {"mode": "fail_open_limited", "after_days": 3},
  "hmac": "base64(HMAC-SHA256(secret_device, canonical_json_without_hmac))"
}
```
* **Canonical JSON:** `json.dumps(obj_without_hmac, sort_keys=True, separators=(",", ":"), ensure_ascii=False)` mã hóa UTF-8.
* **Kiểm tra chữ ký:** Dùng `hmac.compare_digest` (constant-time). Sai chữ ký → từ chối áp dụng và ghi log `[L2][agent ]`.

---

## 4. Event JSON (Chỉ 7 trường hiển thị + `idempotency_key`)
* **Schema bắt buộc:** `ts, device_id, child_id, type, subject, duration_sec, policy_id` (+ `idempotency_key` UUID v4 để chống trùng).
* `type` ∈ `{app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked, unlock_request, override_granted}`.
* `subject`: chỉ tên app (`chrome.exe`) hoặc tên miền cấp 2 (`youtube.com`). **Server từ chối (HTTP 422)** nếu `subject` chứa `http://`, `https://`, `/`, `?`, hoặc `&`.

---

## 5. Agent Local IPC API (`127.0.0.1:47800`)
Giao tiếp giữa Windows Service (`Session 0`, Dương) và Tray UI (`User Session`, Tuấn). Yêu cầu header `X-OGK-Local-Token`.
* `GET /status` → `{remaining_min, state, next_lock_at, last_block: {subject, reason, set_by}}`
* `POST /idle` → `{idle_sec}` (Tray UI đo `GetLastInputInfo` gửi cho Service)
* `POST /request` → `{kind: "more_time"|"unblock", subject, note}` (Service chuyển tiếp qua `sync.py` lên Server)
* `GET /transparency` → `{collected_fields: [...], not_collected: [...], today_summary: {...}}`

---

## 6. Bảng Database (SQLite WAL mode + `busy_timeout=5000`)
`parents`, `children`, `devices`, `enroll_codes`, `policies`, `events`, `commands`, `requests`, `audit_log`, `sessions`.
Mọi bảng gắn với dữ liệu trẻ/thiết bị đều truy vấn qua kiểm tra `parent_id = current_user.id` ở tầng DB.

---

## 7. Các quyết định kỹ thuật đã chốt
- [x] **Offline mode:** `fail_open_limited` — giữ policy đã cache trong SQLite cục bộ; sau `after_days = 3` ngày mất mạng vẫn áp dụng quota/chặn theo cache nhưng **không khóa cứng oan** nếu mạng gia đình hỏng kéo dài; khi có mạng lại tự đồng bộ lô sự kiện kèm `idempotency_key`.
- [x] **Local IPC port:** `127.0.0.1:47800` kèm `X-OGK-Local-Token` lưu quyền đọc chỉ định cho user phiên hiện tại.
- [x] **Secret thiết bị:** Ngẫu nhiên 32 byte tạo lúc `/enroll`, trả 1 lần cho Agent lưu DPAPI/ACL; Server lưu bản mã hóa AES-GCM + SHA-256 hash.
- [x] **Tự động xóa dữ liệu (Retention):** Event quá **90 ngày** tự động xóa; hỗ trợ nút phụ huynh `DELETE /children/{id}/data`.

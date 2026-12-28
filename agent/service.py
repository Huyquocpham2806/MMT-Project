"""Windows Service dieu phoi trung tam (OGK-Agent) chay duoi quyen LocalSystem.

Module nay thuoc phan viec cua Duong (Khoi A - Luong L0, L1, L2, L3, L4, L5, L6).
Nhiem vu chinh:
1. Dieu phoi dong bo 3 module thuc thi: ``timekeeper.py``, ``appctl.py``, ``dnsproxy.py``.
2. Quan ly kho dem SQLite cuc bo (WAL + busy_timeout=5000) trong ``ProgramData\\OGK``
   de luu Policy da xac thuc HMAC (chay duoc khi mat mang) va hang doi su kien offline.
3. Cung cap Local IPC HTTP API tai ``127.0.0.1:47800`` (xac thuc bang ``X-OGK-Local-Token``
   hoac ``Authorization: Bearer``) de giao tiep voi Tray UI cua Tuan:
   - ``GET /status``
   - ``POST /idle``
   - ``POST /request``
   - ``GET /transparency``
4. Ket noi voi ``agent/sync.py`` (cua Huy) de gui Heartbeat 60s, dong bo ``server_ts`` (M6),
   nap nong Policy moi sau khi kiem tra HMAC (L2), day lo su kien (L4) va nhan lenh khan
   qua WebSocket ``/ws/agent`` trong < 5 giay (L5).
5. Bao dam nguyen tac minh bach NT1: neu co phien nguoi dung dang dang nhap ma Tray UI
   khong hien thi duoc, Service tu dung sach se (tuyet doi khong chay an).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import json
import logging
import math
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol

from agent.appctl import AppController
from agent.dnsproxy import DOH_BLOCK_DOMAINS, DNSFilterEngine, DNSProxyServer, load_categories_csv
from agent.platform_win import (
    DEFAULT_SERVICE_NAME,
    LOCAL_IPC_HOST,
    LOCAL_IPC_PORT,
    apply_admin_only_acl,
    apply_browser_doh_disable,
    apply_dns_firewall_guard,
    apply_local_token_acl,
    block_active_ips_temporarily,
    clear_hosts_managed_block,
    configure_service_recovery,
    ensure_all_interfaces_loopback_dns,
    flush_dns_cache,
    get_active_network_interfaces,
    get_data_dir,
    get_device_fingerprint,
    get_foreground_process_pid,
    get_idle_seconds_local,
    get_local_token_path,
    install_windows_close_handler,
    is_current_process_admin,
    is_interactive_user_logged_in,
    is_tray_process_running,
    is_workstation_locked,
    launch_tray_in_active_session,
    load_or_create_local_token,
    lock_active_session,
    remove_dns_firewall_guard,
    restore_browser_doh_policies,
    restore_interface_dns_dhcp,
    restore_interface_dns_dhcp_ipv6,
    sync_hosts_doh_block,
    unblock_temp_domain_ips,
    verify_local_token,
)
from agent.timekeeper import VALID_EVENT_TYPES, Timekeeper, default_schedule_6_11

LOGGER = logging.getLogger(__name__)

_FORBIDDEN_SUBJECT_TOKENS = ("http://", "https://", "/", "\\", "?", "&")
_REQUIRED_EVENT_FIELDS = frozenset(
    {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
)
_MAX_IPC_BODY_BYTES = 16384
_MAX_EVENT_QUEUE_SIZE = 50_000
_MAX_PROCESSED_CMD_IDS = 512
_IPC_AUTH_FAIL_LIMIT = 20
_IPC_REQUEST_LIMIT = 10
_IPC_IDLE_LIMIT = 120
_IPC_RATE_WINDOW_SEC = 60.0
_IPC_SOCKET_TIMEOUT_SEC = 5.0
_APP_CHECKPOINT_INTERVAL_SEC = 30.0
_WTS_SESSION_LOCK = 0x7
_WTS_SESSION_UNLOCK = 0x8


class PolicyVerificationError(RuntimeError):
    """Phat sinh khi Policy khong vuot qua buoc kiem tra chu ky HMAC-SHA256."""


class SyncClientProtocol(Protocol):
    """Giao dien chuan khop 100% voi ``AgentSyncClient`` trong ``agent/sync.py`` (Huy)."""

    credentials: Any
    store: Any

    def ping(self) -> dict[str, Any]: ...

    def heartbeat(
        self,
        local_policy_version: int,
        used_sec_today: int,
        state: str = "active",
    ) -> dict[str, Any]: ...

    def fetch_and_verify_policy(self) -> dict[str, Any]: ...

    def queue_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int,
        policy_id: str,
    ) -> str: ...

    def flush_events(self, batch_size: int = 100) -> dict[str, int]: ...

    def submit_request(self, kind: str, subject: str, note: str = "") -> dict[str, Any]: ...

    async def listen_commands_ws(
        self,
        on_command: Callable[[dict[str, Any]], Awaitable[None]],
        stop_check: Callable[[], bool] | None = None,
    ) -> None: ...


def build_default_policy(
    child_id: str = "ch_default",
    policy_id: str = "pol_default",
    set_by: str = "Phụ huynh",
    version: int = 0,
) -> dict[str, Any]:
    """Tao Policy mac dinh an toan cho tre 6-11 tuoi khi chua co cache tu Server."""
    return {
        "policy_id": policy_id,
        "policy_version": version,
        "child_id": child_id,
        "age_group": "6-11",
        "set_by": set_by,
        "set_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "daily_quota_min": {"weekday": 90, "weekend": 120},
        "schedule": default_schedule_6_11(),
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "app_rules": {"mode": "blocklist", "items": []},
        "domain_rules": {
            "blocked": [],
            "allowed": ["wikipedia.org"],
            "blocked_categories": ["games", "social", "inappropriate"],
        },
        "safesearch": True,
        "exempt": ["school.example.edu.vn", "111.gov.vn"],
        "offline": {"mode": "fail_open_limited", "after_days": 3},
    }


def _canonical_policy_bytes(policy: dict[str, Any]) -> bytes:
    """Chuan hoa Policy JSON (bo truong ``hmac``) dung quy tac docs/CONTRACT.md."""
    payload = {k: v for k, v in policy.items() if k != "hmac"}
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return encoded.encode("utf-8")


def verify_policy_hmac_safe(policy: dict[str, Any], secret_b64: str) -> bool:
    """Kiem tra chu ky HMAC-SHA256 cua Policy bang so sanh thoi gian hang so.

    Ly do bao mat: Ngan chan tan cong sua doi Policy tren duong truyen hoac trong tep
    cache (IT05). Neu ``common.policy_sign`` (cua Huy) co san thi goi truc tiep de bao
    dam dong nhat 100%; neu chay doc lap thi dung cung thuat toan trong CONTRACT.md.
    """
    try:
        from common.policy_sign import verify_policy_hmac  # type: ignore[import-not-found]

        return bool(verify_policy_hmac(policy, secret_b64))
    except ImportError:
        pass

    provided = policy.get("hmac")
    if not isinstance(provided, str) or not provided or not secret_b64:
        return False
    try:
        key = base64.urlsafe_b64decode(secret_b64.encode("ascii"))
    except Exception:  # noqa: BLE001
        return False
    digest = hmac.new(key, _canonical_policy_bytes(policy), hashlib.sha256).digest()
    expected = base64.b64encode(digest).decode("ascii")
    return hmac.compare_digest(provided.encode("ascii"), expected.encode("ascii"))


# ----------------------------------------------------------------------
# 1. Kho dem SQLite cuc bo (WAL mode + busy_timeout=5000)
# ----------------------------------------------------------------------


class LocalAgentStore:
    """Kho dem SQLite cuc bo cho Policy gan nhat va hang doi su kien offline (L2/L4).

    Luoc do bang dong nhat voi ``LocalSyncStore`` trong ``agent/sync.py`` de dam bao
    khong xung dot khi tich hop 3 thanh vien.
    """

    def __init__(self, db_path: Path, *, max_queue_size: int = _MAX_EVENT_QUEUE_SIZE) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_queue_size = max(10, int(max_queue_size))
        self._lock = threading.Lock()
        self._init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Mo ket noi SQLite WAL va bao dam dong file handle ngay khi xong (tranh khoa tep Windows)."""
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS cached_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS runtime_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    state_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """)

    def save_policy(self, policy: dict[str, Any]) -> None:
        """Luu ban Policy hop le gan nhat de dung khi khoi dong khong co mang."""
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        version = int(policy.get("policy_version", 0))
        payload = json.dumps(policy, ensure_ascii=False)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cached_policy (id, version, policy_json, updated_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    version=excluded.version,
                    policy_json=excluded.policy_json,
                    updated_at=excluded.updated_at
                """,
                (version, payload, now_iso),
            )

    def load_policy(self) -> dict[str, Any] | None:
        """Nap ban Policy da luu trong cache (neu co)."""
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT policy_json FROM cached_policy WHERE id = 1").fetchone()
        return json.loads(row[0]) if row else None

    def enqueue_event(self, event: dict[str, Any]) -> str:
        """Them mot su kien 7 truong (+ idempotency_key) vao hang doi offline."""
        missing = _REQUIRED_EVENT_FIELDS - set(event.keys())
        if missing:
            raise ValueError(f"Su kien thieu truong bat buoc: {sorted(missing)}")
        if event["type"] not in VALID_EVENT_TYPES:
            raise ValueError(f"Loai su kien khong hop le: {event['type']}")

        idem_key = str(event.get("idempotency_key") or uuid.uuid4())
        stored = {
            "idempotency_key": idem_key,
            "ts": str(event["ts"]),
            "device_id": str(event["device_id"]),
            "child_id": str(event["child_id"]),
            "type": str(event["type"]),
            "subject": str(event["subject"]),
            "duration_sec": max(0, int(event["duration_sec"])),
            "policy_id": str(event["policy_id"]),
        }
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO event_queue (idempotency_key, payload_json, created_at)
                VALUES (?, ?, ?)
                """,
                (idem_key, json.dumps(stored, ensure_ascii=False), now_iso),
            )
            # Gioi han hang doi SQLite theo FIFO de chong tan cong lam day o cung (CWE-770).
            count_row = conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()
            total = int(count_row[0]) if count_row else 0
            if total > self.max_queue_size:
                excess = total - self.max_queue_size
                conn.execute(
                    """
                    DELETE FROM event_queue
                    WHERE id IN (SELECT id FROM event_queue ORDER BY id ASC LIMIT ?)
                    """,
                    (excess,),
                )
        return idem_key

    def peek_events(self, limit: int = 100) -> list[tuple[int, dict[str, Any]]]:
        """Doc toi da ``limit`` su kien cu nhat trong hang doi."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, payload_json FROM event_queue ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [(int(r[0]), json.loads(r[1])) for r in rows]

    def delete_events(self, row_ids: list[int]) -> None:
        """Xoa cac su kien da duoc Server xac nhan."""
        if not row_ids:
            return
        placeholders = ",".join("?" for _ in row_ids)
        with self._lock, self._connect() as conn:
            conn.execute(f"DELETE FROM event_queue WHERE id IN ({placeholders})", row_ids)

    def count_queued_events(self) -> int:
        """Dem so su kien dang cho dong bo."""
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM event_queue").fetchone()
        return int(row[0]) if row else 0

    def purge_all(self) -> None:
        """Xoa sach toan bo hang doi su kien cuc bo khi nhan lenh ``purge`` (F3/L5)."""
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM event_queue")

    def clear_all_state(self) -> None:
        """Xoa sach Policy cache, hang doi su kien va bo dem gio khi ghep doi moi / reset."""
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM event_queue")
            conn.execute("DELETE FROM cached_policy")
            conn.execute("DELETE FROM runtime_state")

    def save_runtime_state(self, state: dict[str, Any]) -> None:
        """Luu trang thai bo dem gio & moc UTC tin cay chong reset quota khi khoi dong lai may."""
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        payload = json.dumps(state, ensure_ascii=False)
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runtime_state (id, state_json, updated_at)
                VALUES (1, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    state_json=excluded.state_json,
                    updated_at=excluded.updated_at
                """,
                (payload, now_iso),
            )

    def load_runtime_state(self) -> dict[str, Any] | None:
        """Doc trang thai bo dem gio da luu truoc lan khoi dong lai."""
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT state_json FROM runtime_state WHERE id = 1").fetchone()
        return json.loads(row[0]) if row else None


# ----------------------------------------------------------------------
# 2. Local IPC HTTP Server (127.0.0.1:47800, Service <-> Tray UI)
# ----------------------------------------------------------------------


class _LocalIPCHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        core: OGKAgentCore,
        local_token: str,
        *,
        auth_fail_limit: int = _IPC_AUTH_FAIL_LIMIT,
        request_limit: int = _IPC_REQUEST_LIMIT,
    ) -> None:
        self.core = core
        self.local_token = local_token
        self._auth_fail_limit = auth_fail_limit
        self._request_limit = request_limit
        self._idle_limit = _IPC_IDLE_LIMIT
        self._rate_lock = threading.Lock()
        self._auth_failures: deque[float] = deque()
        self._child_requests: deque[float] = deque()
        self._idle_reports: deque[float] = deque()
        super().__init__(server_address, _LocalIPCRequestHandler)

    def _prune(self, bucket: deque[float], now: float) -> None:
        cutoff = now - _IPC_RATE_WINDOW_SEC
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def is_auth_rate_limited(self) -> bool:
        """Chong do token Local IPC bang brute-force (CWE-307)."""
        now = time.monotonic()
        with self._rate_lock:
            self._prune(self._auth_failures, now)
            return len(self._auth_failures) >= self._auth_fail_limit

    def record_auth_failure(self) -> None:
        now = time.monotonic()
        with self._rate_lock:
            self._prune(self._auth_failures, now)
            self._auth_failures.append(now)

    def allow_child_request(self) -> bool:
        """Gioi han tan suat POST /request de chong spam yeu cau lam tran DB/Dashboard."""
        now = time.monotonic()
        with self._rate_lock:
            self._prune(self._child_requests, now)
            if len(self._child_requests) >= self._request_limit:
                return False
            self._child_requests.append(now)
            return True

    def allow_idle_report(self) -> bool:
        """Gioi han tan suat POST /idle de chong spam khuech dai idle_sec (CWE-770)."""
        now = time.monotonic()
        with self._rate_lock:
            self._prune(self._idle_reports, now)
            if len(self._idle_reports) >= self._idle_limit:
                return False
            self._idle_reports.append(now)
            return True


class _LocalIPCRequestHandler(BaseHTTPRequestHandler):
    """Xu ly API noi bo 127.0.0.1:47800 cho Tray UI (CONTRACT.md muc 5)."""

    def setup(self) -> None:
        super().setup()
        # Dat timeout socket de vo hieu hoa tan cong Slowloris giu ket noi mo vo han.
        self.connection.settimeout(_IPC_SOCKET_TIMEOUT_SEC)

    def log_message(self, format: str, *args: Any) -> None:
        # Khong in log truy cap HTTP mac dinh ra stderr va tuyet doi khong log token/note.
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _extract_token(self) -> str | None:
        """Chap nhan ca ``X-OGK-Local-Token`` (CONTRACT v1.0) va ``Authorization: Bearer`` (Tray UI)."""
        direct = self.headers.get("X-OGK-Local-Token")
        if direct:
            return direct.strip()
        auth = self.headers.get("Authorization")
        if auth and auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return None

    def _is_valid_host_header(self) -> bool:
        """Chi chap nhan Host loopback de chong tan cong DNS Rebinding tu trinh duyet."""
        host = (self.headers.get("Host") or "").strip().lower()
        if not host:
            return True
        hostname = host.split(":", maxsplit=1)[0]
        return hostname in ("127.0.0.1", "localhost")

    def _is_authorized(self) -> bool:
        """Kiem tra Host loopback va token Local IPC theo thoi gian hang so."""
        if not self._is_valid_host_header():
            return False
        server: _LocalIPCHTTPServer = self.server  # type: ignore[assignment]
        return verify_local_token(server.local_token, self._extract_token())

    def _read_json_body(self) -> dict[str, Any] | None:
        length_raw = self.headers.get("Content-Length")
        if length_raw is None:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing_content_length"})
            return None
        try:
            length = int(length_raw)
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_content_length"})
            return None
        if length < 0 or length > _MAX_IPC_BODY_BYTES:
            self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "payload_too_large"})
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_json"})
            return None
        if not isinstance(data, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "json_object_required"})
            return None
        return data

    def _check_auth_and_rate_limit(self) -> bool:
        """Kiem tra gioi han brute-force truoc, sau do xac thuc Host & token."""
        server: _LocalIPCHTTPServer = self.server  # type: ignore[assignment]
        if server.is_auth_rate_limited():
            self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "too_many_requests"})
            return False
        if not self._is_authorized():
            server.record_auth_failure()
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
            return False
        return True

    def do_GET(self) -> None:
        if not self._check_auth_and_rate_limit():
            return

        server: _LocalIPCHTTPServer = self.server  # type: ignore[assignment]
        path = self.path.split("?", maxsplit=1)[0]
        if path == "/status":
            server.core.mark_tray_seen()
            self._send_json(HTTPStatus.OK, server.core.get_local_status())
        elif path == "/transparency":
            server.core.mark_tray_seen()
            self._send_json(HTTPStatus.OK, server.core.get_transparency_report())
        else:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

    def do_POST(self) -> None:
        if not self._check_auth_and_rate_limit():
            return

        server: _LocalIPCHTTPServer = self.server  # type: ignore[assignment]
        path = self.path.split("?", maxsplit=1)[0]
        body = self._read_json_body()
        if body is None:
            return

        if path == "/idle":
            if not server.allow_idle_report():
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "too_many_requests"})
                return
            idle_raw = body.get("idle_sec")
            if (
                isinstance(idle_raw, bool)
                or not isinstance(idle_raw, (int, float))
                or not math.isfinite(idle_raw)
                or idle_raw < 0
            ):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_idle_sec"})
                return
            tray_visible = body.get("tray_visible")
            if tray_visible is not None and not isinstance(tray_visible, bool):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_tray_visible"})
                return
            effective_idle = server.core.report_idle(float(idle_raw), tray_visible=tray_visible)
            self._send_json(HTTPStatus.OK, {"status": "ok", "idle_sec": effective_idle})
            return

        if path == "/request":
            if not server.allow_child_request():
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "too_many_requests"})
                return
            kind = str(body.get("kind") or "").strip().lower()
            subject = str(body.get("subject") or "").strip().lower()
            note = str(body.get("note") or "").strip()
            try:
                result = server.core.handle_child_request(kind, subject, note)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            self._send_json(HTTPStatus.CREATED, result)
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})


class LocalIPCServer:
    """May chu HTTP noi bo gan cung ``127.0.0.1`` de giao tiep giua Service va Tray UI."""

    def __init__(
        self,
        core: OGKAgentCore,
        local_token: str,
        *,
        host: str = LOCAL_IPC_HOST,
        port: int = LOCAL_IPC_PORT,
    ) -> None:
        # Ly do bao mat: Chi bind tren dia chi loopback de khong bao gio lo API ra mang LAN.
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError("Local IPC chi duoc phep bind tren loopback 127.0.0.1")
        self.core = core
        self.local_token = local_token
        self.host = host
        self.port = port
        self._server: _LocalIPCHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._server is None:
            return self.port
        return int(self._server.server_address[1])

    def start(self) -> None:
        if self._server is not None:
            return
        self._server = _LocalIPCHTTPServer(
            (self.host, self.port),
            self.core,
            self.local_token,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="ogk-local-ipc",
            daemon=True,
        )
        self._thread.start()
        LOGGER.info("[L1][agent ] Local IPC listening on http://%s:%d", self.host, self.bound_port)

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        LOGGER.info("[L1][agent ] Local IPC stopped")


# ----------------------------------------------------------------------
# 3. Bo dieu phoi trung tam OGKAgentCore
# ----------------------------------------------------------------------


@dataclass
class AgentConfig:
    """Cau hinh chay cho ``OGKAgentCore``."""

    device_id: str = "dev_local"
    data_dir: Path | None = None
    local_token: str | None = None
    ipc_host: str = LOCAL_IPC_HOST
    ipc_port: int = LOCAL_IPC_PORT
    enable_ipc: bool = True
    enable_dns_proxy: bool = True
    dns_listen_host: str = "127.0.0.1"
    dns_listen_port: int = 53
    dns_enable_tcp: bool = False
    dns_upstream_host: str = "1.1.1.1"
    dns_upstream_port: int = 53
    categories_csv: Path | None = None
    manage_system_dns: bool = False
    network_interface: str = ""
    tick_interval_sec: float = 1.0
    app_scan_interval_sec: float = 2.0
    heartbeat_interval_sec: float = 60.0
    dns_watchdog_interval_sec: float = 15.0
    enforce_tray_presence: bool = True
    tray_grace_sec: float = 30.0
    tray_heartbeat_timeout_sec: float = 15.0
    tray_relaunch_max_attempts: int = 2
    harden_acl: bool = False
    lock_mode: str = "os"
    ca_cert_path: Path | None = None
    pinned_cert_sha256: str | None = None


class OGKAgentCore:
    """Dieu phoi toan bo vong doi OGK-Agent (L0-L6) mot cach an toan da luong."""

    def __init__(
        self,
        config: AgentConfig | None = None,
        *,
        sync_client: SyncClientProtocol | None = None,
        store: LocalAgentStore | None = None,
        timekeeper: Timekeeper | None = None,
        appctl: AppController | None = None,
        dns_engine: DNSFilterEngine | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], datetime] | None = None,
        is_user_logged_in_fn: Callable[[], bool] = is_interactive_user_logged_in,
        is_workstation_locked_fn: Callable[[], bool] = is_workstation_locked,
        is_tray_running_fn: Callable[[], bool] = is_tray_process_running,
        launch_tray_fn: Callable[[], bool] | None = None,
        lock_workstation_fn: Callable[[], bool] = lock_active_session,
        local_idle_fn: Callable[[], float] = get_idle_seconds_local,
        flush_dns_fn: Callable[[], bool] | None = None,
        dns_watchdog_fn: Callable[[str], Any] | None = None,
    ) -> None:
        self.config = config or AgentConfig()
        self.data_dir = get_data_dir(self.config.data_dir)
        self.sync_client = sync_client
        self._monotonic_fn = monotonic_fn
        self._wall_clock_fn = (
            wall_clock_fn if wall_clock_fn is not None else lambda: datetime.now(UTC)
        )
        self._is_user_logged_in_fn = is_user_logged_in_fn
        self._is_workstation_locked_fn = is_workstation_locked_fn
        self._is_tray_running_fn = is_tray_running_fn
        self._lock_workstation_fn = lock_workstation_fn
        self._local_idle_fn = local_idle_fn
        self._flush_dns_fn = flush_dns_fn if flush_dns_fn is not None else flush_dns_cache
        self._dns_watchdog_fn = dns_watchdog_fn or (
            lambda iface: ensure_all_interfaces_loopback_dns(
                interfaces=[iface] if iface else None,
                expected_dns=self.config.dns_listen_host,
                enforce_ipv6=True,
            )
        )

        self._lock = threading.RLock()
        self._stop_lock = threading.Lock()
        self._stopped = False
        self._stop_event = threading.Event()
        self._sync_now_event = threading.Event()
        self.stop_reason: str = ""

        # Xac dinh device_id uu tien tu credentials da ghep doi.
        creds = getattr(sync_client, "credentials", None)
        device_id = getattr(creds, "device_id", None) or self.config.device_id
        child_id = getattr(creds, "child_id", None) or "ch_default"
        self.device_id = str(device_id)

        self.store = store or LocalAgentStore(self.data_dir / "agent_cache.db")
        self.local_token = self.config.local_token or load_or_create_local_token(self.data_dir)
        self._launch_tray_fn: Callable[[], bool] = launch_tray_fn or (
            lambda: launch_tray_in_active_session(local_token=self.local_token)
        )

        if self.config.harden_acl and is_current_process_admin():
            apply_admin_only_acl(self.data_dir)
            token_path = get_local_token_path(self.data_dir)
            if token_path.exists():
                apply_local_token_acl(token_path)

        # Nap Policy ban dau tu cache cuc bo (L2 offline) hoac Policy mac dinh 6-11 tuoi.
        initial_policy = self._load_initial_policy(child_id)
        self._current_policy: dict[str, Any] = initial_policy

        self.timekeeper = timekeeper or Timekeeper(
            device_id=self.device_id,
            policy=initial_policy,
            monotonic_fn=self._monotonic_fn,
            wall_clock_fn=self._wall_clock_fn,
        )
        self.appctl = appctl or AppController(
            device_id=self.device_id,
            policy=initial_policy,
            foreground_pid_fn=get_foreground_process_pid if sys.platform == "win32" else None,
            monotonic_fn=self._monotonic_fn,
            wall_clock_fn=self._wall_clock_fn,
        )
        cat_map = (
            load_categories_csv(self.config.categories_csv) if self.config.categories_csv else {}
        )
        self.dns_engine = dns_engine or DNSFilterEngine(
            device_id=self.device_id,
            policy=initial_policy,
            category_map=cat_map,
            upstream_host=self.config.dns_upstream_host,
            upstream_port=self.config.dns_upstream_port,
            on_event=self._record_event,
            on_block=self._on_enforcement_block,
            query_dedup_sec=5.0,
            monotonic_fn=self._monotonic_fn,
            wall_clock_fn=self._wall_clock_fn,
        )

        self.dns_server: DNSProxyServer | None = (
            DNSProxyServer(
                self.dns_engine,
                listen_host=self.config.dns_listen_host,
                listen_port=self.config.dns_listen_port,
                enable_tcp=self.config.dns_enable_tcp,
            )
            if self.config.enable_dns_proxy
            else None
        )
        self.ipc_server: LocalIPCServer | None = (
            LocalIPCServer(
                self,
                self.local_token,
                host=self.config.ipc_host,
                port=self.config.ipc_port,
            )
            if self.config.enable_ipc
            else None
        )

        # Trang thai tuong tac voi Tray UI va bo dem minh bach.
        now_init = self._monotonic_fn()
        self._last_idle_sec: float = 0.0
        self._last_idle_report_mono: float | None = None
        self._last_active_mono: float = now_init
        self._tray_last_seen_mono: float | None = None
        self._tray_missing_since_mono: float | None = None
        self._tray_relaunch_attempts: int = 0
        self._last_tray_relaunch_mono: float | None = None
        self._scm_session_locked: bool | None = None
        self._recent_enforcement_block: dict[str, str] | None = None
        self._block_seq: int = 0
        self._last_block_notify_mono: float = 0.0
        self._last_block_notify_subject: str = ""
        self._blocked_count_today: int = 0
        self._last_app_scan_mono: float = now_init - self.config.app_scan_interval_sec
        self._last_app_checkpoint_mono: float = now_init
        self._last_dns_check_mono: float = now_init
        self._last_state_save_mono: float = now_init
        self._last_lock_attempt_mono: float | None = None
        self._processed_command_ids: deque[str] = deque(maxlen=_MAX_PROCESSED_CMD_IDS)
        self._processed_command_set: set[str] = set()
        self._threads: list[threading.Thread] = []

        # Khoi phuc thoi luong da dung trong ngay & moc UTC cao nhat (chong reboot/lui BIOS clock).
        # Chi khoi phuc neu trang thai thuoc dung ``device_id`` hien tai (khong ke thua so phut
        # cua lan ghep doi cu sau khi phu huynh go thiet bi va ghep lai tu dau).
        saved_state = self.store.load_runtime_state()
        if saved_state is not None:
            saved_dev_id = str(saved_state.get("device_id") or "").strip()
            if saved_dev_id and saved_dev_id != self.device_id:
                LOGGER.info(
                    "[L1][agent ] Ignoring runtime_state from previous device %s (current=%s)",
                    saved_dev_id,
                    self.device_id,
                )
            else:
                rollback_event = self.timekeeper.restore_state(saved_state)
                if rollback_event is not None:
                    self._record_event(rollback_event)

    def _load_initial_policy(self, default_child_id: str) -> dict[str, Any]:
        """Nap Policy da luu trong cache SQLite khi khoi dong offline (L2)."""
        cached: dict[str, Any] | None = None
        if self.sync_client is not None and hasattr(self.sync_client, "store"):
            try:
                cached = self.sync_client.store.load_policy()
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("[L2][agent ] Unable to load policy from sync store: %s", exc)
        if cached is None:
            cached = self.store.load_policy()

        if cached is not None:
            secret = getattr(getattr(self.sync_client, "credentials", None), "secret_device", None)
            if secret and not verify_policy_hmac_safe(cached, str(secret)):
                LOGGER.warning(
                    "[L2][agent ] Cached policy HMAC invalid; falling back to default 6-11 policy"
                )
            else:
                LOGGER.info(
                    "[L2][agent ] Loaded cached policy v%s for offline enforcement",
                    cached.get("policy_version", 0),
                )
                return cached
        return build_default_policy(child_id=default_child_id)

    # ------------------------------------------------------------------
    # Quan ly su kien, chinh sach va lenh khan
    # ------------------------------------------------------------------

    def _record_event(self, event: dict[str, Any]) -> None:
        """Ghi nhan su kien 7 truong vao hang doi offline (va sync.py neu co)."""
        with self._lock:
            if event.get("type") in ("blocked_app", "blocked_domain"):
                self._blocked_count_today += 1

        if (
            self.sync_client is not None
            and getattr(self.sync_client, "credentials", None) is not None
        ):
            try:
                self.sync_client.queue_event(
                    event_type=str(event["type"]),
                    subject=str(event["subject"]),
                    duration_sec=int(event["duration_sec"]),
                    policy_id=str(event["policy_id"]),
                )
                return
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning(
                    "[L4][agent ] sync_client.queue_event failed, using local db: %s", exc
                )

        self.store.enqueue_event(event)

    def _on_enforcement_block(self, block_info: dict[str, str]) -> None:
        """Cap nhat thong tin chan gan nhat tu appctl / dnsproxy cho Tray UI (NT4)."""
        now_mono = self._monotonic_fn()
        subj = str(block_info.get("subject") or "").strip().lower()
        with self._lock:
            self._recent_enforcement_block = dict(block_info)
            if (
                subj != self._last_block_notify_subject
                or (now_mono - self._last_block_notify_mono) >= 8.0
            ):
                self._block_seq += 1
                self._last_block_notify_mono = now_mono
                self._last_block_notify_subject = subj

    @property
    def policy_version(self) -> int:
        with self._lock:
            return int(self._current_policy.get("policy_version", 0))

    def apply_policy(
        self,
        policy: dict[str, Any],
        *,
        secret_device: str | None = None,
        require_hmac: bool = False,
        persist: bool = True,
        allow_downgrade: bool = False,
    ) -> None:
        """Xac thuc HMAC, chong ha cap phien ban va nap nong Policy (L2).

        Ly do bao mat:
        1. Kiem tra chu ky HMAC-SHA256 bang so sanh thoi gian hang so (chong sua 1 ky tu - IT05).
        2. Chong tan cong phat lai / ha cap chinh sach (Policy Rollback / Replay - CWE-294):
           tu choi ban Policy cu co ``policy_version < current_version`` du chu ky van hop le.
        3. Rang buoc dung ``child_id`` cua thiet bi da ghep doi (chong danh trao ho so tre).
        """
        effective_secret = secret_device or getattr(
            getattr(self.sync_client, "credentials", None), "secret_device", None
        )
        if (require_hmac or effective_secret) and (
            not effective_secret or not verify_policy_hmac_safe(policy, str(effective_secret))
        ):
            LOGGER.warning(
                "[L2][agent ] Policy v%s HMAC verification FAILED; rejecting update",
                policy.get("policy_version"),
            )
            raise PolicyVerificationError("Policy HMAC verification failed")

        new_version = int(policy.get("policy_version", 0))
        if not allow_downgrade and new_version < self.policy_version:
            LOGGER.warning(
                "[L2][agent ] Policy rollback rejected: incoming v%d < current v%d",
                new_version,
                self.policy_version,
            )
            raise PolicyVerificationError("Policy version rollback rejected")

        enrolled_child_id = getattr(
            getattr(self.sync_client, "credentials", None), "child_id", None
        )
        incoming_child_id = str(policy.get("child_id") or "")
        if enrolled_child_id and incoming_child_id and incoming_child_id != str(enrolled_child_id):
            LOGGER.warning(
                "[L2][agent ] Policy child_id mismatch (%s != %s); rejecting",
                incoming_child_id,
                enrolled_child_id,
            )
            raise PolicyVerificationError("Policy child_id mismatch")

        # Validate du 3 phan truoc khi ap dung de tranh cap nhat do dang.
        from agent.appctl import AppPolicy
        from agent.dnsproxy import DNSPolicy
        from agent.timekeeper import TimePolicy

        time_pol = TimePolicy.from_policy_dict(policy)
        app_pol = AppPolicy.from_policy_dict(policy)
        dns_pol = DNSPolicy.from_policy_dict(policy)

        with self._lock:
            prev_dns_blocked = self.dns_engine.policy.blocked
            self.timekeeper.update_policy(time_pol)
            self.appctl.update_policy(app_pol)
            self.dns_engine.update_policy(dns_pol)
            self._current_policy = dict(policy)
            # Ep quet lai ung dung ngay o nhip tiep theo (< 1s) de chan app dang mo tuc thi.
            self._last_app_scan_mono = 0.0

        newly_blocked = dns_pol.blocked - prev_dns_blocked
        newly_unblocked = prev_dns_blocked - dns_pol.blocked
        if self.config.manage_system_dns:
            if newly_unblocked:
                unblock_temp_domain_ips(newly_unblocked)
            if newly_blocked:
                # Nhom theo tung ten mien goc de khi chan lien tiep (vd TikTok roi YouTube)
                # KHONG ghi de nhau, va cat ngay socket TCP dang ESTABLISHED bang SetTcpEntry.
                raw_newly_blocked = [
                    str(d).strip().lower().rstrip(".")
                    for d in ((policy.get("domain_rules") or {}).get("blocked") or [])
                    if str(d).strip().lower().rstrip(".") in newly_blocked
                ]
                cut_keys = raw_newly_blocked or sorted(newly_blocked)

                def _cut_sockets_async(keys: list[str]) -> None:
                    for dom_key in keys:
                        ips = self.dns_engine.get_recent_ips_for_domains({dom_key})
                        if not ips:
                            ips = self.dns_engine.resolve_upstream_ips_best_effort(dom_key)
                        if ips:
                            block_active_ips_temporarily(ips, domain_key=dom_key, duration_sec=65.0)

                threading.Thread(
                    target=_cut_sockets_async,
                    args=(cut_keys,),
                    name="ogk-cut-sockets",
                    daemon=True,
                ).start()

        if persist:
            self.store.save_policy(policy)
            if self.sync_client is not None and hasattr(self.sync_client, "store"):
                try:
                    self.sync_client.store.save_policy(policy)
                except Exception as exc:  # noqa: BLE001
                    LOGGER.warning("[L2][agent ] Failed to mirror policy to sync store: %s", exc)

        if self.config.enable_dns_proxy:
            if sys.platform == "win32":
                threading.Thread(
                    target=self._flush_dns_fn,
                    name="ogk-flush-dns",
                    daemon=True,
                ).start()
            else:
                try:
                    self._flush_dns_fn()
                except OSError as exc:
                    LOGGER.warning("[L2][agent ] Failed to flush OS DNS cache: %s", exc)

        LOGGER.info(
            "[L2][agent ] Policy v%d verified OK, applied to timekeeper, appctl & dnsproxy",
            time_pol.policy_version,
        )

    def handle_command(self, command: dict[str, Any]) -> list[dict[str, Any]]:
        """Thuc thi lenh khan tu phu huynh (lock / unlock / add_time / purge) trong < 5s (L5).

        Ly do bao mat: Chong phat lai lenh (Command Replay - vi du nhan trung ``add_time``
        qua ca WebSocket lan Heartbeat) bang bang dedup theo ``command["id"]``.
        """
        cmd_id = str(command.get("id") or "").strip()
        if cmd_id:
            with self._lock:
                if cmd_id in self._processed_command_set:
                    LOGGER.info(
                        "[L5][agent ] Duplicate command id=%s ignored (anti-replay)", cmd_id
                    )
                    return []
                if len(self._processed_command_ids) == self._processed_command_ids.maxlen:
                    evicted = self._processed_command_ids.popleft()
                    self._processed_command_set.discard(evicted)
                self._processed_command_ids.append(cmd_id)
                self._processed_command_set.add(cmd_id)

        cmd = str(command.get("cmd") or "").strip().lower()
        if cmd == "sync_policy":
            self._sync_now_event.set()
            LOGGER.info(
                "[L2][agent ] Received sync_policy push; triggering immediate policy refresh"
            )
            return []
        if cmd == "purge":
            with self._lock:
                self.store.purge_all()
                if self.sync_client is not None and hasattr(self.sync_client, "store"):
                    self.sync_client.store.purge_all()
                self._blocked_count_today = 0
                self._recent_enforcement_block = None
                self.appctl.clear_last_block()
                self.dns_engine.clear_last_block()
            LOGGER.info("[L5][agent ] Executed PURGE command; cleared local telemetry queue")
            return []

        minutes_raw = command.get("minutes")
        minutes = int(minutes_raw) if minutes_raw is not None else None
        set_by = command.get("set_by")
        with self._lock:
            events = self.timekeeper.apply_command(
                cmd,
                minutes=minutes,
                set_by=str(set_by) if set_by else None,
            )
            if cmd in ("unlock", "add_time"):
                self._recent_enforcement_block = None

        for ev in events:
            self._record_event(ev)

        if cmd == "lock":
            now_mono = self._monotonic_fn()
            self.persist_runtime_state()
            if self._should_use_os_lock(now_mono):
                self._last_lock_attempt_mono = now_mono
                self._lock_workstation_fn()
            else:
                LOGGER.info(
                    "[L5][agent ] Lock overlay active on Tray UI; skipping OS LockWorkStation"
                )
            self._sync_now_event.set()
        elif cmd in ("unlock", "add_time"):
            self._last_lock_attempt_mono = None
            self.persist_runtime_state()
            self._sync_now_event.set()
        return events

    def _should_use_os_lock(self, now_mono: float) -> bool:
        """Quyet dinh dung LockWorkStation cua Windows hay nhuong cho man hinh khoa Tray Overlay.

        Khi ``lock_mode == 'overlay'`` va Tray UI dang ket noi binh thuong, Tray hien man hinh
        khoa toan man hinh co nut 'Xin them thoi gian'. Neu Tray mat ket noi/bi tat, tu dong
        fallback ve OS LockWorkStation de khong the tat Tray de vuot khoa.
        """
        if self.config.lock_mode != "overlay":
            return True
        with self._lock:
            last_seen = self._tray_last_seen_mono
        tray_alive = (
            last_seen is not None
            and (now_mono - last_seen) <= self.config.tray_heartbeat_timeout_sec
        )
        return not tray_alive

    def persist_runtime_state(self) -> None:
        """Luu trang thai bo dem gio hien tai xuong SQLite WAL cuc bo."""
        with self._lock:
            snapshot = self.timekeeper.export_state()
            snapshot["device_id"] = self.device_id
        self.store.save_runtime_state(snapshot)

    # ------------------------------------------------------------------
    # Giao tiep Local IPC (Service <-> Tray UI) va minh bach NT1
    # ------------------------------------------------------------------

    def set_scm_session_locked(self, locked: bool | None) -> None:
        """Cap nhat trang thai khoa man hinh chuan tu thong bao SCM WTS_SESSION_LOCK/UNLOCK."""
        with self._lock:
            self._scm_session_locked = locked

    def mark_tray_seen(self) -> None:
        """Ghi nhan Tray UI dang hien dien va giao tiep voi Service."""
        with self._lock:
            self._tray_last_seen_mono = self._monotonic_fn()
            self._tray_missing_since_mono = None
            self._tray_relaunch_attempts = 0

    def report_idle(self, idle_sec: float, *, tray_visible: bool | None = None) -> float:
        """Nhan thoi gian idle tu Tray UI voi tran chong gia mao khong cong don.

        Ly do bao mat:
        1. Dung moc ``_last_active_mono`` (khong cong don +5s moi request va khong tha
           long lan goi dau tien) de chan ca loi gui 86400s lan dau lan spam POST /idle.
        2. TUYET DOI khong cho client HTTP tu dung Service chi bang co ``tray_visible=False``
           (ngan Standard User dung token cuc bo lam cong tac tu huy Service); thay vao do
           dat lai trang thai de Service kiem tra va tu khoi chay lai Tray UI.
        """
        now_mono = self._monotonic_fn()
        raw_idle = min(max(0.0, float(idle_sec)), 86400.0)
        with self._lock:
            if raw_idle <= 5.0:
                self._last_active_mono = max(self._last_active_mono, now_mono - raw_idle)
                clamped = raw_idle
            else:
                max_plausible = max(0.0, now_mono - self._last_active_mono) + 2.0
                if raw_idle > max_plausible:
                    LOGGER.warning(
                        "[L3][agent ] Implausible idle_sec=%.1fs (max_plausible=%.1fs); clamped",
                        raw_idle,
                        max_plausible,
                    )
                    clamped = max_plausible
                else:
                    clamped = raw_idle
            self._last_idle_sec = clamped
            self._last_idle_report_mono = now_mono
            if tray_visible is False:
                # Khong tu huy Service tuc thi; kich hoat quy trinh kiem tra/khoi chay lai Tray.
                self._tray_last_seen_mono = None
            else:
                self._tray_last_seen_mono = now_mono
                self._tray_missing_since_mono = None
                self._tray_relaunch_attempts = 0
        if tray_visible is False:
            LOGGER.warning(
                "[L3][agent ] Client reported tray_visible=False; triggering Tray verification/relaunch"
            )
            self.check_tray_transparency()
        return clamped

    def get_local_status(self) -> dict[str, Any]:
        """Tra ve payload JSON dung chuan ``GET /status`` cho Tray UI."""
        with self._lock:
            # Khi het gio/grace/locked phai tra last_block cua timekeeper (quyet dinh khoa),
            # tuyet doi khong tra de thong bao chan app/web cu lam ly do khoa may (NT4).
            rem_sec = self.timekeeper.remaining_sec()
            if rem_sec > 0.0 and self.timekeeper.state not in ("grace", "locked"):
                block_override = self._recent_enforcement_block
            else:
                block_override = None
            status_payload = self.timekeeper.get_status(last_block_override=block_override)
            status_payload["lock_mode"] = self.config.lock_mode
            status_payload["block_seq"] = self._block_seq
            return status_payload

    def get_transparency_report(self) -> dict[str, Any]:
        """Tra ve payload JSON cho ``GET /transparency`` (CONTRACT.md muc 5 & NT1/NT2)."""
        with self._lock:
            status = self.timekeeper.get_status()
            return {
                "collected_fields": [
                    "ts",
                    "device_id",
                    "child_id",
                    "type",
                    "subject",
                    "duration_sec",
                    "policy_id",
                ],
                "not_collected": [
                    "full_url",
                    "window_title",
                    "keystrokes",
                    "screenshots",
                    "messages",
                    "emails",
                    "documents",
                ],
                "today_summary": {
                    "used_sec_today": self.timekeeper.used_sec_today,
                    "remaining_min": status["remaining_min"],
                    "state": status["state"],
                    "blocked_count": self._blocked_count_today,
                    "policy_version": self.policy_version,
                    "set_by": self.timekeeper.policy.set_by,
                },
            }

    def handle_child_request(self, kind: str, subject: str, note: str) -> dict[str, Any]:
        """Tiep nhan yeu cau 'Xin them gio' / 'Bi chan nham' tu tre va chuyen len Server (L5)."""
        if kind not in ("more_time", "unblock"):
            raise ValueError("kind phai la 'more_time' hoac 'unblock'")
        if not note or len(note) > 500:
            raise ValueError("note phai tu 1 den 500 ky tu")
        if any(tok in subject for tok in _FORBIDDEN_SUBJECT_TOKENS):
            raise ValueError("subject khong duoc chua URL day du")

        # Tray UI cua Tuan gui subject='' voi 'more_time', trong khi Server yeu cau len >= 1.
        normalized_subject = subject if subject else ("screen_time" if kind == "more_time" else "")
        if not normalized_subject or len(normalized_subject) > 128:
            raise ValueError("subject khong hop le")

        with self._lock:
            policy_id = self.timekeeper.policy.policy_id
            child_id = self.timekeeper.policy.child_id

        self._record_event(
            {
                "ts": self._wall_clock_fn().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "device_id": self.device_id,
                "child_id": child_id,
                "type": "unlock_request",
                "subject": normalized_subject,
                "duration_sec": 0,
                "policy_id": policy_id,
            }
        )

        forwarded = False
        if (
            self.sync_client is not None
            and getattr(self.sync_client, "credentials", None) is not None
        ):
            try:
                self.sync_client.submit_request(kind=kind, subject=normalized_subject, note=note)
                forwarded = True
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("[L5][agent ] Unable to forward child request right now: %s", exc)

        LOGGER.info(
            "[L5][agent ] Accepted child request kind=%s subject=%s forwarded=%s",
            kind,
            normalized_subject,
            forwarded,
        )
        return {
            "status": "accepted",
            "kind": kind,
            "subject": normalized_subject,
            "forwarded": forwarded,
        }

    def check_tray_transparency(self) -> bool:
        """Bao dam NT1 (luon hien Tray) NHUNG khong cho Standard User tu huy Service.

        Ly do bao mat:
        - Khi co phien nguoi dung dang nhap ma Tray UI bi tat/mat ket noi, Service (SYSTEM)
          se chu dong khoi chay lai Tray UI (``_launch_tray_fn``) va ghi nhan canh bao.
        - Chi tu dung Service khi khong the khoi tao/hien thi Tray UI o muc he thong
          sau ``tray_relaunch_max_attempts`` lan thu va qua ``tray_grace_sec`` (NT1).
        """
        if not self.config.enforce_tray_presence:
            return True

        now_mono = self._monotonic_fn()
        if not self._is_user_logged_in_fn():
            with self._lock:
                self._tray_missing_since_mono = None
                self._tray_relaunch_attempts = 0
            return True

        with self._lock:
            last_seen = self._tray_last_seen_mono

        recently_polled = (
            last_seen is not None
            and (now_mono - last_seen) <= self.config.tray_heartbeat_timeout_sec
        )
        if recently_polled or self._is_tray_running_fn():
            with self._lock:
                self._tray_missing_since_mono = None
                self._tray_relaunch_attempts = 0
            return True

        # Tray vang mat -> thu tu khoi chay lai vao phien nguoi dung truoc khi ket luan loi UI.
        should_attempt_relaunch = False
        with self._lock:
            if self._tray_missing_since_mono is None:
                self._tray_missing_since_mono = now_mono
            missing_sec = now_mono - self._tray_missing_since_mono
            relaunch_cooldown_ok = (
                self._last_tray_relaunch_mono is None
                or (now_mono - self._last_tray_relaunch_mono) >= 5.0
            )
            if (
                self._tray_relaunch_attempts < self.config.tray_relaunch_max_attempts
                and relaunch_cooldown_ok
            ):
                self._tray_relaunch_attempts += 1
                self._last_tray_relaunch_mono = now_mono
                should_attempt_relaunch = True
            policy_id = self.timekeeper.policy.policy_id
            child_id = self.timekeeper.policy.child_id

        if should_attempt_relaunch:
            launched = False
            try:
                launched = bool(self._launch_tray_fn())
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("[L3][agent ] Tray relaunch attempt raised error: %s", exc)
            self._record_event(
                {
                    "ts": self._wall_clock_fn().astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "device_id": self.device_id,
                    "child_id": child_id,
                    "type": "quota_warning",
                    "subject": "tray_relaunch" if launched else "tray_launch_failed",
                    "duration_sec": 0,
                    "policy_id": policy_id,
                }
            )
            if launched:
                with self._lock:
                    self._tray_missing_since_mono = None
                LOGGER.info("[L3][agent ] Relaunched Tray UI; keeping OGK Agent protected")
                return True

        if missing_sec >= self.config.tray_grace_sec:
            LOGGER.error(
                "[L3][agent ] Tray UI could not be displayed for %.1fs after relaunch attempts; stopping agent (NT1)",
                missing_sec,
            )
            self.request_stop("tray_unavailable")
            return False
        return True

    # ------------------------------------------------------------------
    # Chu ky thuc thi (1s) va chu ky dong bo Heartbeat (60s)
    # ------------------------------------------------------------------

    def _current_idle_sec(self, now_mono: float) -> float:
        with self._lock:
            if (
                self._last_idle_report_mono is not None
                and (now_mono - self._last_idle_report_mono) <= 10.0
            ):
                return self._last_idle_sec
        try:
            return max(0.0, float(self._local_idle_fn()))
        except OSError:
            return 0.0

    def step_enforcement(self) -> bool:
        """Chay 1 chu ky thuc thi (timekeeper + appctl + NT1 + DNS watchdog)."""
        if not self.check_tray_transparency():
            return False

        now_mono = self._monotonic_fn()
        idle_sec = self._current_idle_sec(now_mono)
        with self._lock:
            scm_locked = self._scm_session_locked
        screen_locked = scm_locked if scm_locked is not None else self._is_workstation_locked_fn()

        with self._lock:
            prev_state = self.timekeeper.state
            tick_result = self.timekeeper.tick(idle_sec=idle_sec, screen_locked=screen_locked)

        if tick_result.state != prev_state:
            self.persist_runtime_state()
            self._sync_now_event.set()

        for ev in tick_result.events:
            self._record_event(ev)

        if tick_result.should_lock_now:
            if self._should_use_os_lock(now_mono) and (
                self._last_lock_attempt_mono is None
                or (now_mono - self._last_lock_attempt_mono) >= 3.0
            ):
                self._last_lock_attempt_mono = now_mono
                self._lock_workstation_fn()
        elif screen_locked or tick_result.state != "locked":
            self._last_lock_attempt_mono = None

        # Quet ung dung theo chu ky app_scan_interval_sec (mac dinh 2s).
        # Khi man hinh khoa hoac tre dang ranh (idle), van chan app nhung KHONG tinh thoi luong.
        if (now_mono - self._last_app_scan_mono) >= self.config.app_scan_interval_sec:
            self._last_app_scan_mono = now_mono
            scan_res = self.appctl.scan_once(
                track_usage=(not screen_locked and tick_result.state == "active")
            )
            for ev in scan_res.events:
                self._record_event(ev)
            if scan_res.last_block is not None:
                self._on_enforcement_block(scan_res.last_block)

        # Chot thoi luong app dang mo dinh ky moi 5 phut (tranh mat so lieu khi tat nong may).
        if (now_mono - self._last_app_checkpoint_mono) >= _APP_CHECKPOINT_INTERVAL_SEC:
            self._last_app_checkpoint_mono = now_mono
            for ev in self.appctl.flush_active_durations(clear_active=False):
                self._record_event(ev)

        # Luu dinh ky trang thai bo dem gio moi 10s (chong reset quota khi tat nong/reboot may).
        if (now_mono - self._last_state_save_mono) >= 10.0:
            self._last_state_save_mono = now_mono
            self.persist_runtime_state()

        # Watchdog DNS card mang (M3 - chong doi DNS thu cong sang 8.8.8.8).
        if (
            self.config.manage_system_dns
            and not self._stop_event.is_set()
            and (now_mono - self._last_dns_check_mono) >= self.config.dns_watchdog_interval_sec
        ):
            self._last_dns_check_mono = now_mono
            self._dns_watchdog_fn(self.config.network_interface)

        return not self._stop_event.is_set()

    def sync_once(self) -> dict[str, Any] | None:
        """Chay 1 nhip dong bo voi OGK Server (Heartbeat + Policy HMAC + Commands + Events)."""
        if self.sync_client is None or getattr(self.sync_client, "credentials", None) is None:
            return None

        with self._lock:
            local_ver = self.policy_version
            used_sec = self.timekeeper.used_sec_today
            state = self.timekeeper.state

        hb = self.sync_client.heartbeat(
            local_policy_version=local_ver,
            used_sec_today=used_sec,
            state=state,
        )

        # M6: Dong bo dong ho tin cay voi server_ts.
        if hb.get("server_ts"):
            with self._lock:
                skew_event = self.timekeeper.sync_server_time(hb["server_ts"])
            if skew_event is not None:
                self._record_event(skew_event)

        # L2: Neu server co policy_version moi -> tai, xac thuc HMAC va nap nong.
        server_ver = int(hb.get("policy_version", local_ver))
        if server_ver > local_ver:
            new_policy = self.sync_client.fetch_and_verify_policy()
            self.apply_policy(new_policy, persist=True)
            # Bao lai ngay phien ban & trang thai moi len Server de Dashboard thay tuc thi.
            with self._lock:
                updated_ver = self.policy_version
                updated_used = self.timekeeper.used_sec_today
                updated_state = self.timekeeper.state
            try:
                self.sync_client.heartbeat(
                    local_policy_version=updated_ver,
                    used_sec_today=updated_used,
                    state=updated_state,
                )
            except Exception as exc:  # noqa: BLE001
                LOGGER.debug("[L2][agent ] Follow-up heartbeat skipped: %s", exc)

        # L5: Thuc thi danh sach lenh cho trong phan hoi heartbeat (du phong khi WS dut).
        for cmd in hb.get("commands") or []:
            if isinstance(cmd, dict) and cmd.get("cmd"):
                self.handle_command(cmd)

        # L4: Day lo su kien dang dem trong SQLite len Server (co idempotency_key).
        self.sync_client.flush_events()
        return hb

    # ------------------------------------------------------------------
    # Vong lap nen & khoi dong / dung sach se
    # ------------------------------------------------------------------

    def _enforcement_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                if not self.step_enforcement():
                    break
            except Exception:
                LOGGER.exception("[L3][agent ] Error in enforcement loop")
            self._stop_event.wait(self.config.tick_interval_sec)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.is_set():
            self._sync_now_event.clear()
            try:
                self.sync_once()
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("[L1][agent ] Heartbeat/sync failed (staying offline): %s", exc)
            # Cho chu ky heartbeat hoac thuc day ngay khi co lenh khan (lock/unlock/add_time).
            self._sync_now_event.wait(timeout=self.config.heartbeat_interval_sec)

    def _ws_loop(self) -> None:
        if self.sync_client is None:
            return
        backoff = 1.0
        while not self._stop_event.is_set():
            if getattr(self.sync_client, "credentials", None) is None:
                self._stop_event.wait(5.0)
                continue

            async def _run_ws() -> None:
                async def _on_cmd(cmd: dict[str, Any]) -> None:
                    self.handle_command(cmd)

                assert self.sync_client is not None
                await self.sync_client.listen_commands_ws(
                    on_command=_on_cmd,
                    stop_check=self._stop_event.is_set,
                )

            try:
                asyncio.run(_run_ws())
                backoff = 1.0
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning(
                    "[L5][agent ] WebSocket disconnected (%s); reconnecting in %.0fs",
                    exc,
                    backoff,
                )
                self._stop_event.wait(backoff)
                backoff = min(30.0, backoff * 2.0)

    def start(self) -> None:
        """Khoi dong Local IPC, DNS Proxy va cac luong thuc thi / dong bo."""
        with self._stop_lock:
            self._stopped = False
        self._stop_event.clear()
        if self.ipc_server is not None:
            self.ipc_server.start()
        if self.dns_server is not None:
            self.dns_server.start()
        if self.config.manage_system_dns:
            apply_browser_doh_disable()
            apply_dns_firewall_guard()
            sync_hosts_doh_block(sorted(DOH_BLOCK_DOMAINS))
            self._dns_watchdog_fn(self.config.network_interface)
            self._flush_dns_fn()

        worker_specs: list[tuple[str, Callable[[], None]]] = [
            ("ogk-enforce", self._enforcement_loop),
        ]
        if self.sync_client is not None:
            worker_specs.append(("ogk-heartbeat", self._heartbeat_loop))
            worker_specs.append(("ogk-ws", self._ws_loop))

        self._threads = []
        for name, target in worker_specs:
            t = threading.Thread(target=target, name=name, daemon=True)
            t.start()
            self._threads.append(t)

        LOGGER.info(
            "[L0][agent ] OGK Agent started (device=%s, policy_v=%d)",
            self.device_id,
            self.policy_version,
        )

    def request_stop(self, reason: str = "requested") -> None:
        """Phat tin hieu dung sach se cho toan bo vong lap."""
        if not self.stop_reason:
            self.stop_reason = reason
        self._stop_event.set()
        self._sync_now_event.set()

    def wait_until_stopped(self, timeout: float | None = None) -> bool:
        """Cho den khi Service nhan tin hieu dung."""
        return self._stop_event.wait(timeout=timeout)

    def stop(self) -> None:
        """Dung sach se moi luong, dong DNS Proxy, Local IPC va khoi phuc DNS card mang.

        Ham an toan khi duoc goi dong thoi tu ca Console close handler (nut X tren
        PowerShell) va khoi ``finally``; uu tien tra DNS/Firewall ve mac dinh truoc khi
        cho cac luong nen dung de tranh kẹt DNS 127.0.0.1 khi cua so bi dong gap.
        """
        self.request_stop("shutdown")
        with self._stop_lock:
            if self._stopped:
                return
            self._stopped = True

            # Uu tien khoi phuc DNS/Firewall/hosts/DoH truoc de ke ca khi Windows dong
            # gap cua so Console (CTRL_CLOSE_EVENT ~5s), mang tren may tre van hoat dong lai ngay.
            if self.config.manage_system_dns:
                try:
                    remove_dns_firewall_guard()
                    clear_hosts_managed_block()
                    restore_browser_doh_policies()
                    targets = (
                        [self.config.network_interface]
                        if self.config.network_interface
                        else get_active_network_interfaces()
                    )
                    for iface in targets:
                        restore_interface_dns_dhcp(iface)
                        restore_interface_dns_dhcp_ipv6(iface)
                    self._flush_dns_fn()
                except Exception as exc:  # noqa: BLE001
                    LOGGER.warning("[L0][agent ] Failed to restore DNS on shutdown: %s", exc)

            if self.dns_server is not None:
                self.dns_server.stop()
            if self.ipc_server is not None:
                self.ipc_server.stop()

            for thread in self._threads:
                if thread is not threading.current_thread():
                    thread.join(timeout=1.5)
            self._threads.clear()

            for ev in self.appctl.flush_active_durations(clear_active=True):
                try:
                    self._record_event(ev)
                except Exception as exc:  # noqa: BLE001
                    LOGGER.warning(
                        "[L4][agent ] Could not flush app_stop event on shutdown: %s", exc
                    )

            try:
                self.persist_runtime_state()
            except OSError as exc:
                LOGGER.warning("[L3][agent ] Could not persist runtime state on shutdown: %s", exc)

            LOGGER.info("[L0][agent ] OGK Agent stopped cleanly (reason=%s)", self.stop_reason)


def reset_local_agent(
    data_dir: Path,
    *,
    network_interface: str = "",
) -> dict[str, Any]:
    """Reset toan bo ket noi OGK tren may tre ve trang thai ban dau chi voi 1 lenh.

    Thuc hien tuan tu:
    1. Dung cac tien trinh OGK Tray/Agent cu dang chay (chi khop ``agent.tray`` / ``agent.service``).
    2. Go Firewall rules ``OGK-DNS-Guard-*``, xoa block DoH trong ``hosts``, khoi phuc DoH Policy.
    3. Tra DNS IPv4 & IPv6 cua moi card mang dang bat ve DHCP tu dong + flush DNS cache.
    4. Xoa sach thu muc du lieu ghep doi cuc bo (``data_dir``).
    """
    stopped_pids: list[int] = []
    if sys.platform == "win32":
        try:
            import psutil

            my_pid = os.getpid()
            targets_procs: list[Any] = []
            for proc in psutil.process_iter(["pid", "cmdline"]):
                try:
                    pid = int(proc.info.get("pid") or 0)
                    if not pid or pid == my_pid:
                        continue
                    cmdline = " ".join(proc.info.get("cmdline") or []).lower()
                    if "agent.tray" in cmdline or "agent.service" in cmdline:
                        proc.terminate()
                        targets_procs.append(proc)
                        stopped_pids.append(pid)
                except (psutil.Error, OSError):
                    continue
            if targets_procs:
                _gone, alive = psutil.wait_procs(targets_procs, timeout=2.0)
                for proc in alive:
                    try:
                        proc.kill()
                    except (psutil.Error, OSError):
                        pass
                if alive:
                    psutil.wait_procs(alive, timeout=1.0)
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("[L0][agent ] Could not terminate existing OGK processes: %s", exc)

    remove_dns_firewall_guard()
    clear_hosts_managed_block()
    restore_browser_doh_policies()
    targets = [network_interface] if network_interface else get_active_network_interfaces()
    for iface in targets:
        restore_interface_dns_dhcp(iface)
        restore_interface_dns_dhcp_ipv6(iface)
    flush_dns_cache()

    removed_data_dir = False
    if data_dir.exists():
        # Thu xoa thu muc toi da 3 lan (doi Windows nha file handle SQLite sau khi tat process).
        for attempt in range(3):
            try:
                shutil.rmtree(data_dir)
                removed_data_dir = True
                break
            except OSError as exc:
                if attempt < 2:
                    time.sleep(0.35)
                else:
                    LOGGER.warning("[L0][agent ] Could not remove %s cleanly: %s", data_dir, exc)
        # Du phong neu 1 tep van bi giu handle: xoa sach bang du lieu ben trong agent_cache.db.
        if not removed_data_dir:
            cache_db = data_dir / "agent_cache.db"
            if cache_db.exists():
                try:
                    LocalAgentStore(cache_db).clear_all_state()
                except Exception as exc:  # noqa: BLE001
                    LOGGER.warning("[L0][agent ] Could not clear agent_cache.db tables: %s", exc)

    LOGGER.info(
        "[L0][agent ] Reset completed (stopped=%d, interfaces=%d, removed_data_dir=%s, path=%s)",
        len(stopped_pids),
        len(targets),
        removed_data_dir,
        data_dir,
    )
    return {
        "stopped_pids": stopped_pids,
        "restored_interfaces": list(targets),
        "removed_data_dir": removed_data_dir,
    }


# ----------------------------------------------------------------------
# 4. Windows Service Framework (pywin32 - chay duoi LocalSystem)
# ----------------------------------------------------------------------


def _build_sync_client(
    server_url: str,
    data_dir: Path,
    *,
    ca_cert_path: Path | None = None,
    pinned_cert_sha256: str | None = None,
) -> SyncClientProtocol | None:
    """Tu dong nap ``AgentSyncClient`` tu ``agent/sync.py`` (Huy) kem TLS Cert Pinning."""
    if not server_url:
        return None
    try:
        from agent.sync import AgentSyncClient  # type: ignore[import-not-found]
    except ImportError:
        LOGGER.warning("[L0][agent ] agent.sync not installed yet; running in local-only mode")
        return None
    return AgentSyncClient(
        server_url=server_url,
        state_dir=data_dir,
        ca_cert_path=ca_cert_path,
        pinned_cert_sha256=pinned_cert_sha256,
    )


try:
    import servicemanager  # type: ignore[import-untyped]
    import win32event  # type: ignore[import-untyped]
    import win32service  # type: ignore[import-untyped]
    import win32serviceutil  # type: ignore[import-untyped]

    HAS_PYWIN32_SERVICE = True
except ImportError:
    HAS_PYWIN32_SERVICE = False


if HAS_PYWIN32_SERVICE:

    class OGKWindowsService(win32serviceutil.ServiceFramework):  # type: ignore[misc]
        """Dich vu nen Windows chinh thuc cua OGK-Agent (khong chay an - NT1)."""

        _svc_name_ = DEFAULT_SERVICE_NAME
        _svc_display_name_ = "OGK Child Safety Companion Service"
        _svc_description_ = (
            "Công cụ đồng hành minh bạch hỗ trợ quản lý thời gian, ứng dụng và lọc DNS cho trẻ."
        )

        def __init__(self, args: list[str]) -> None:
            super().__init__(args)
            self._win_stop_event = win32event.CreateEvent(None, 0, 0, None)
            self._core: OGKAgentCore | None = None

        def SvcStop(self) -> None:
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING)
            if self._core is not None:
                self._core.request_stop("scm_stop")
            win32event.SetEvent(self._win_stop_event)

        def SvcShutdown(self) -> None:
            """Xu ly khi Windows tat may: luu quota va chot thoi luong app dang mo."""
            if self._core is not None:
                self._core.request_stop("os_shutdown")
            win32event.SetEvent(self._win_stop_event)

        def SvcOtherEx(self, control: int, event_type: int, data: Any) -> None:
            """Nhan su kien khoa/mo khoa phien Windows truc tiep tu SCM (chong gia mao LogonUI)."""
            if control == win32service.SERVICE_CONTROL_SESSIONCHANGE and self._core is not None:
                if event_type == _WTS_SESSION_LOCK:
                    self._core.set_scm_session_locked(True)
                elif event_type == _WTS_SESSION_UNLOCK:
                    self._core.set_scm_session_locked(False)

        def SvcDoRun(self) -> None:
            logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
            servicemanager.LogMsg(
                servicemanager.EVENTLOG_INFORMATION_TYPE,
                servicemanager.PYS_SERVICE_STARTED,
                (self._svc_name_, ""),
            )
            data_dir = get_data_dir()
            server_url = ""
            ca_cert_path: Path | None = None
            pinned_sha256: str | None = None
            cfg_file = data_dir / "agent_config.json"
            if cfg_file.exists():
                try:
                    raw_cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
                    server_url = str(raw_cfg.get("server_url") or "")
                    if raw_cfg.get("ca_cert_path"):
                        ca_cert_path = Path(str(raw_cfg["ca_cert_path"]))
                    if raw_cfg.get("pinned_cert_sha256"):
                        pinned_sha256 = str(raw_cfg["pinned_cert_sha256"]).strip()
                except (OSError, json.JSONDecodeError):
                    server_url = ""

            sync_client = _build_sync_client(
                server_url,
                data_dir,
                ca_cert_path=ca_cert_path,
                pinned_cert_sha256=pinned_sha256,
            )
            self._core = OGKAgentCore(
                AgentConfig(
                    data_dir=data_dir,
                    harden_acl=True,
                    dns_enable_tcp=True,
                    enforce_tray_presence=True,
                    ca_cert_path=ca_cert_path,
                    pinned_cert_sha256=pinned_sha256,
                ),
                sync_client=sync_client,
            )
            try:
                self._core.start()
                while not self._core.wait_until_stopped(timeout=1.0):
                    wait_rc = win32event.WaitForSingleObject(self._win_stop_event, 0)
                    if wait_rc == win32event.WAIT_OBJECT_0:
                        break
            finally:
                self._core.stop()


def main(argv: list[str] | None = None) -> int:
    """Diem vao dong lenh: ho tro ``--dev``, ``--ping``, ``--enroll``, va lenh SCM."""
    args_list = list(sys.argv[1:] if argv is None else argv)
    if (
        HAS_PYWIN32_SERVICE
        and args_list
        and args_list[0] in ("install", "update", "remove", "start", "stop", "restart", "debug")
    ):
        win32serviceutil.HandleCommandLine(OGKWindowsService, argv=[sys.argv[0], *args_list])
        return 0

    parser = argparse.ArgumentParser(description="OGK Windows Agent Service & Dev Runner")
    parser.add_argument("--dev", action="store_true", help="Chay truc tiep o console de thu nghiem")
    parser.add_argument(
        "--server-url", default="", help="URL OGK Server (vi du http://127.0.0.1:8000)"
    )
    parser.add_argument("--data-dir", type=Path, default=None, help="Thu muc du lieu cuc bo")
    parser.add_argument("--ca-cert", type=Path, default=None, help="Duong dan chung chi CA pin TLS")
    parser.add_argument("--pin-sha256", default="", help="SHA-256 fingerprint chung chi Server")
    parser.add_argument("--ipc-port", type=int, default=LOCAL_IPC_PORT)
    parser.add_argument("--dns-port", type=int, default=5353)
    parser.add_argument(
        "--manage-system-dns",
        action="store_true",
        help="Tu dong tro DNS card mang Windows ve 127.0.0.1 (can Admin + --dns-port 53)",
    )
    parser.add_argument(
        "--heartbeat-interval",
        type=float,
        default=3.0,
        help="Chu ky dong bo heartbeat/su kien o che do --dev (giay, toi thieu 2s)",
    )
    parser.add_argument(
        "--lock-mode",
        choices=("overlay", "os"),
        default="overlay",
        help="Che do khoa may: overlay (man hinh khoa OGK co nut xin them gio) hoac os (Win+L)",
    )
    parser.add_argument("--no-dns-proxy", action="store_true")
    parser.add_argument("--no-tray-check", action="store_true")
    parser.add_argument("--ping", action="store_true", help="L0: kiem tra /ping toi Server")
    parser.add_argument("--enroll", default="", help="L1: nhap ma ghep doi 8 ky tu")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="Khoi phuc DNS/Firewall/hosts ve mac dinh va xoa sach du lieu ghep doi cuc bo",
    )
    parser.add_argument(
        "--configure-recovery",
        action="store_true",
        help="Cau hinh sc.exe failure tu khoi dong lai Service (M5)",
    )
    parsed = parser.parse_args(args_list)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    if parsed.reset:
        target_dir = parsed.data_dir if parsed.data_dir is not None else get_data_dir(None)
        reset_local_agent(target_dir)
        return 0

    data_dir = get_data_dir(parsed.data_dir)
    pinned_sha256 = parsed.pin_sha256.strip() or None

    if parsed.configure_recovery:
        return 0 if configure_service_recovery(DEFAULT_SERVICE_NAME) else 1

    if parsed.ping:
        sync_client = _build_sync_client(
            parsed.server_url,
            data_dir,
            ca_cert_path=parsed.ca_cert,
            pinned_cert_sha256=pinned_sha256,
        )
        if sync_client is None:
            LOGGER.error("[L0][agent ] Can --server-url va module agent.sync de ping Server")
            return 1
        sync_client.ping()
        return 0

    if parsed.enroll:
        # Khoa ACL SYSTEM/Administrators ngay truoc khi ghi device_creds.dat (chong lo secret).
        if is_current_process_admin():
            apply_admin_only_acl(data_dir)
        sync_client = _build_sync_client(
            parsed.server_url,
            data_dir,
            ca_cert_path=parsed.ca_cert,
            pinned_cert_sha256=pinned_sha256,
        )
        if sync_client is None or not hasattr(sync_client, "enroll"):
            LOGGER.error("[L1][agent ] Can --server-url va module agent.sync de ghep doi")
            return 1
        sync_client.enroll(
            code=parsed.enroll.strip(),
            fingerprint=get_device_fingerprint(),
            hostname=socket.gethostname(),
        )
        # Xoa sach cache/runtime_state (used_sec_today, policy cu) cua lan ghep doi truoc
        # de thiet bi moi bat dau tu 0 phut sach se.
        cache_db = data_dir / "agent_cache.db"
        if cache_db.exists():
            try:
                LocalAgentStore(cache_db).clear_all_state()
            except Exception as exc:  # noqa: BLE001
                LOGGER.warning("[L1][agent ] Could not clear previous agent_cache.db: %s", exc)
        if is_current_process_admin():
            apply_admin_only_acl(data_dir)
        return 0

    if parsed.dev:
        if parsed.manage_system_dns and parsed.dns_port != 53:
            LOGGER.warning(
                "[L3][agent ] --manage-system-dns thuong can --dns-port 53 (hien tai=%d)",
                parsed.dns_port,
            )
        if parsed.manage_system_dns and sys.platform == "win32" and not is_current_process_admin():
            LOGGER.warning(
                "[L3][agent ] --manage-system-dns can PowerShell quyen Administrator de dat DNS 127.0.0.1"
            )
        sync_client = _build_sync_client(
            parsed.server_url,
            data_dir,
            ca_cert_path=parsed.ca_cert,
            pinned_cert_sha256=pinned_sha256,
        )
        local_token = load_or_create_local_token(data_dir)
        tray_proc_lock = threading.Lock()
        tray_proc_box: list[subprocess.Popen[Any] | None] = [None]

        def _launch_dev_tray() -> bool:
            """Tu khoi chay duy nhat 1 giao dien Tray UI trong cung phien desktop (--dev)."""
            if sys.platform != "win32":
                return False
            with tray_proc_lock:
                existing = tray_proc_box[0]
                if existing is not None and existing.poll() is None:
                    return True
                if is_tray_process_running():
                    return True
                try:
                    env = os.environ.copy()
                    env["OGK_LOCAL_TOKEN"] = local_token
                    tray_proc_box[0] = subprocess.Popen(
                        [sys.executable, "-m", "agent.tray"],
                        env=env,
                        close_fds=True,
                    )
                    LOGGER.info("[L0][agent ] Auto-launched Tray UI in dev session")
                    return True
                except OSError as exc:
                    LOGGER.warning("[L0][agent ] Could not auto-launch Tray UI: %s", exc)
                    return False

        def _stop_dev_tray() -> None:
            with tray_proc_lock:
                proc = tray_proc_box[0]
                tray_proc_box[0] = None
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass

        core = OGKAgentCore(
            AgentConfig(
                data_dir=data_dir,
                local_token=local_token,
                ipc_port=parsed.ipc_port,
                enable_dns_proxy=not parsed.no_dns_proxy,
                dns_listen_port=parsed.dns_port,
                dns_enable_tcp=bool(parsed.manage_system_dns),
                manage_system_dns=bool(parsed.manage_system_dns),
                dns_watchdog_interval_sec=5.0 if parsed.manage_system_dns else 15.0,
                heartbeat_interval_sec=max(2.0, float(parsed.heartbeat_interval)),
                lock_mode=parsed.lock_mode,
                tray_grace_sec=60.0,
                enforce_tray_presence=not parsed.no_tray_check,
            ),
            sync_client=sync_client,
            launch_tray_fn=_launch_dev_tray if not parsed.no_tray_check else None,
        )

        def _shutdown_dev() -> None:
            core.stop()
            _stop_dev_tray()

        core.start()
        # Giu tham chieu callback de ctypes khong GC trong luc PowerShell dang chay;
        # khi nguoi dung bam nut X dong cua so, DNS/Firewall va Tray UI se tu don sach.
        _close_handler_ref = install_windows_close_handler(_shutdown_dev)
        try:
            while not core.wait_until_stopped(timeout=0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            _shutdown_dev()
            _ = _close_handler_ref
        return 0

    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

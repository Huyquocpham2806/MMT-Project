"""Agent-side network synchronization, DPAPI credential storage, and offline SQLite queue."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import json
import os
import socket
import sqlite3
import sys
import threading
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import websockets

from common.logging_cfg import get_logger, log_flow
from common.policy_sign import verify_policy_hmac
from common.tls import build_pinned_ssl_context, verify_pinned_cert_der

_logger = get_logger("ogk.agent.sync")

# CRYPTPROTECT_UI_FORBIDDEN (0x01) binds DPAPI credentials strictly to the running
# LocalSystem / user account instead of CRYPTPROTECT_LOCAL_MACHINE (0x04), so a
# Standard User child account on the same Windows host cannot decrypt device secrets.
DPAPI_PROTECT_FLAGS = 0x01


class PolicyVerificationError(RuntimeError):
    """Raised when a downloaded policy fails HMAC-SHA256 verification."""


@dataclass
class AgentCredentials:
    """Device credentials issued once at enrollment and stored protected at rest."""

    device_id: str
    child_id: str
    access_token: str
    refresh_token: str
    secret_device: str


def _dpapi_protect(data: bytes) -> bytes:
    """Encrypt bytes using Windows DPAPI (`CryptProtectData`); pass-through on non-Windows."""
    if sys.platform != "win32":
        return data

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(data, len(data))
    in_blob = DATA_BLOB(len(data), in_buf)
    out_blob = DATA_BLOB()

    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "OGKDeviceCreds",
        None,
        None,
        None,
        DPAPI_PROTECT_FLAGS,
        ctypes.byref(out_blob),
    ):
        raise OSError("Windows DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    """Decrypt bytes protected by Windows DPAPI; pass-through on non-Windows."""
    if sys.platform != "win32":
        return data

    class DATA_BLOB(ctypes.Structure):
        _fields_ = [("cbData", ctypes.wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = ctypes.create_string_buffer(data, len(data))
    in_blob = DATA_BLOB(len(data), in_buf)
    out_blob = DATA_BLOB()

    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        None,
        None,
        None,
        DPAPI_PROTECT_FLAGS,
        ctypes.byref(out_blob),
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


class LocalSyncStore:
    """SQLite WAL local cache for verified policies and offline telemetry event queue."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cached_policy (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    version INTEGER NOT NULL,
                    policy_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS event_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT UNIQUE NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )

    def save_policy(self, policy: dict[str, Any]) -> None:
        """Persist an HMAC-verified policy locally for offline enforcement."""
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO cached_policy (id, version, policy_json, updated_at)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    version=excluded.version,
                    policy_json=excluded.policy_json,
                    updated_at=excluded.updated_at
                """,
                (int(policy["policy_version"]), json.dumps(policy, ensure_ascii=False), now_iso),
            )

    def load_policy(self) -> dict[str, Any] | None:
        """Load the most recent locally cached policy if available."""
        with self._connect() as conn:
            row = conn.execute("SELECT policy_json FROM cached_policy WHERE id = 1").fetchone()
        return json.loads(row[0]) if row else None

    def enqueue_event(self, event: dict[str, Any]) -> None:
        """Store an outgoing 7-field event locally until acknowledged by server."""
        now_iso = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO event_queue (idempotency_key, payload_json, created_at)
                VALUES (?, ?, ?)
                """,
                (event["idempotency_key"], json.dumps(event, ensure_ascii=False), now_iso),
            )

    def peek_events(self, limit: int = 100) -> list[tuple[int, dict[str, Any]]]:
        """Return up to `limit` queued events ordered oldest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, payload_json FROM event_queue ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [(int(r[0]), json.loads(r[1])) for r in rows]

    def delete_events(self, row_ids: list[int]) -> None:
        """Remove uploaded events after server confirms receipt."""
        if not row_ids:
            return
        placeholders = ",".join("?" for _ in row_ids)
        with self._connect() as conn:
            conn.execute(f"DELETE FROM event_queue WHERE id IN ({placeholders})", row_ids)

    def purge_all(self) -> None:
        """Erase all locally buffered telemetry events upon parent purge command."""
        with self._connect() as conn:
            conn.execute("DELETE FROM event_queue")


class AgentSyncClient:
    """Handles all HTTPS/WebSocket network communication between Windows Agent and OGK Server."""

    def __init__(
        self,
        server_url: str,
        state_dir: Path,
        ca_cert_path: Path | None = None,
        pinned_cert_sha256: str | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.server_url = server_url.rstrip("/")
        self.state_dir = state_dir
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.creds_path = self.state_dir / "device_creds.dat"
        self.store = LocalSyncStore(self.state_dir / "agent_sync.db")
        self._flush_lock = threading.Lock()
        self.ca_cert_path = ca_cert_path
        self.pinned_cert_sha256 = pinned_cert_sha256
        self._pin_verified = False

        ssl_ctx = build_pinned_ssl_context(ca_cert_path) if ca_cert_path else True
        self._owns_client = http_client is None
        self.client = http_client or httpx.Client(
            base_url=self.server_url,
            verify=ssl_ctx,
            timeout=10.0,
        )
        self.credentials = self._load_credentials()

    def verify_server_pin(self) -> None:
        """Verify peer TLS certificate SHA-256 pin before sending credentials over HTTPS."""
        if not self.pinned_cert_sha256:
            return
        parsed = urlparse(self.server_url)
        if parsed.scheme != "https" or not parsed.hostname:
            return
        port = parsed.port or 443
        ctx = build_pinned_ssl_context(self.ca_cert_path)
        with (
            socket.create_connection((parsed.hostname, port), timeout=5.0) as raw_sock,
            ctx.wrap_socket(raw_sock, server_hostname=parsed.hostname) as tls_sock,
        ):
            cert_der = tls_sock.getpeercert(binary_form=True)
        if not cert_der:
            raise RuntimeError("Server presented no TLS certificate")
        verify_pinned_cert_der(cert_der, self.pinned_cert_sha256)
        self._pin_verified = True
        log_flow(_logger, 6, "agent", "TLS certificate pin verified OK")

    def _ensure_server_pin(self) -> None:
        """Verify pinned TLS certificate before sending HTTPS REST requests."""
        if self.pinned_cert_sha256 and not self._pin_verified:
            self.verify_server_pin()

    def close(self) -> None:
        """Close underlying HTTP client if created internally."""
        if self._owns_client:
            self.client.close()

    def _save_credentials(self, creds: AgentCredentials) -> None:
        """Persist credentials protected via DPAPI on Windows or mode 0600 in dev."""
        raw = json.dumps(asdict(creds), ensure_ascii=False).encode("utf-8")
        protected = _dpapi_protect(raw)
        encoded = base64.b64encode(protected)
        self.creds_path.write_bytes(encoded)
        if sys.platform != "win32":
            os.chmod(self.creds_path, 0o600)
        self.credentials = creds

    def _load_credentials(self) -> AgentCredentials | None:
        """Load persisted credentials if device is already enrolled."""
        if not self.creds_path.exists():
            return None
        protected = base64.b64decode(self.creds_path.read_bytes())
        raw = _dpapi_unprotect(protected)
        data = json.loads(raw.decode("utf-8"))
        return AgentCredentials(**data)

    def _auth_headers(self) -> dict[str, str]:
        if self.credentials is None:
            raise RuntimeError("Device is not enrolled")
        return {"Authorization": f"Bearer {self.credentials.access_token}"}

    def ping(self) -> dict[str, Any]:
        """L0 connectivity check with OGK Server."""
        self._ensure_server_pin()
        resp = self.client.get(f"{self.server_url}/ping")
        resp.raise_for_status()
        data = resp.json()
        log_flow(_logger, 0, "agent", f"Ping OK: server_ts={data.get('server_ts')}")
        return data

    def enroll(self, code: str, fingerprint: str, hostname: str) -> AgentCredentials:
        """Pair device using an 8-character parent-issued code and store secrets."""
        self._ensure_server_pin()
        resp = self.client.post(
            f"{self.server_url}/enroll",
            json={"code": code, "fingerprint": fingerprint, "hostname": hostname},
        )
        resp.raise_for_status()
        data = resp.json()
        creds = AgentCredentials(
            device_id=data["device_id"],
            child_id=data["child_id"],
            access_token=data["access_token"],
            refresh_token=data["refresh_token"],
            secret_device=data["secret_device"],
        )
        # Xoa sach hang doi su kien & cache Policy tu lan ghep doi cu (neu co)
        # de tranh loi 403 Forbidden khi gui su kien mang device_id/child_id cu.
        self.store.purge_all()
        self._save_credentials(creds)
        log_flow(
            _logger, 1, "agent", f"Enrolled device {creds.device_id} for child {creds.child_id}"
        )
        return creds

    def refresh_access_token(self) -> None:
        """Rotate access/refresh tokens using stored refresh token."""
        if self.credentials is None:
            raise RuntimeError("Device is not enrolled")
        self._ensure_server_pin()
        resp = self.client.post(
            f"{self.server_url}/token/refresh",
            json={"refresh_token": self.credentials.refresh_token},
        )
        resp.raise_for_status()
        data = resp.json()
        self.credentials.access_token = data["access_token"]
        self.credentials.refresh_token = data["refresh_token"]
        self._save_credentials(self.credentials)

    def _request_with_refresh(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        """Execute authenticated device HTTP call, refreshing JWT once on 401."""
        self._ensure_server_pin()
        resp = self.client.request(
            method, f"{self.server_url}{path}", headers=self._auth_headers(), **kwargs
        )
        if resp.status_code == 401:
            self.refresh_access_token()
            resp = self.client.request(
                method, f"{self.server_url}{path}", headers=self._auth_headers(), **kwargs
            )
        resp.raise_for_status()
        return resp

    def heartbeat(
        self,
        local_policy_version: int,
        used_sec_today: int,
        state: str = "active",
    ) -> dict[str, Any]:
        """Send 60s heartbeat and detect if a newer policy version is available."""
        if self.credentials is None:
            raise RuntimeError("Device is not enrolled")
        agent_ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        resp = self._request_with_refresh(
            "POST",
            "/heartbeat",
            json={
                "device_id": self.credentials.device_id,
                "policy_version": local_policy_version,
                "used_sec_today": used_sec_today,
                "state": state,
                "agent_ts": agent_ts,
            },
        )
        data = resp.json()
        server_ver = int(data["policy_version"])
        log_flow(
            _logger,
            1,
            "agent",
            f"Heartbeat OK local_v={local_policy_version} server_v={server_ver}",
        )
        if server_ver > local_policy_version:
            log_flow(
                _logger,
                2,
                "agent",
                f"Heartbeat detected policy v{server_ver} > local v{local_policy_version}",
            )
        return data

    def fetch_and_verify_policy(self) -> dict[str, Any]:
        """Download latest policy and reject it if HMAC-SHA256 verification fails."""
        if self.credentials is None:
            raise RuntimeError("Device is not enrolled")
        resp = self._request_with_refresh("GET", "/policy")
        policy = resp.json()
        if not verify_policy_hmac(policy, self.credentials.secret_device):
            log_flow(_logger, 2, "agent", "Policy HMAC verification FAILED; rejecting policy")
            raise PolicyVerificationError("Policy HMAC verification failed")

        self.store.save_policy(policy)
        log_flow(
            _logger,
            2,
            "agent",
            f"Policy v{policy.get('policy_version')} HMAC verified OK, cached locally",
        )
        return policy

    def queue_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int,
        policy_id: str,
    ) -> str:
        """Buffer a minimized 7-field event locally with UUID v4 idempotency_key."""
        if self.credentials is None:
            raise RuntimeError("Device is not enrolled")
        idem_key = str(uuid.uuid4())
        event = {
            "idempotency_key": idem_key,
            "ts": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "device_id": self.credentials.device_id,
            "child_id": self.credentials.child_id,
            "type": event_type,
            "subject": subject,
            "duration_sec": duration_sec,
            "policy_id": policy_id,
        }
        self.store.enqueue_event(event)
        return idem_key

    def flush_events(self, batch_size: int = 100) -> dict[str, int]:
        """Upload queued events to Server and remove acknowledged entries."""
        if self.credentials is None:
            return {"accepted": 0, "duplicates": 0}
        with self._flush_lock:
            queued = self.store.peek_events(limit=batch_size)
            if not queued:
                return {"accepted": 0, "duplicates": 0}

            stale_ids: list[int] = []
            valid_ids: list[int] = []
            valid_events: list[dict[str, Any]] = []
            for row_id, ev in queued:
                if (
                    ev.get("device_id") != self.credentials.device_id
                    or ev.get("child_id") != self.credentials.child_id
                ):
                    stale_ids.append(row_id)
                else:
                    valid_ids.append(row_id)
                    valid_events.append(ev)

            if stale_ids:
                self.store.delete_events(stale_ids)
                log_flow(
                    _logger,
                    4,
                    "agent",
                    f"Discarded {len(stale_ids)} stale events from previous pairing",
                )
            if not valid_events:
                return {"accepted": 0, "duplicates": 0}

            resp = self._request_with_refresh("POST", "/events", json={"events": valid_events})
            result = resp.json()
            self.store.delete_events(valid_ids)
            log_flow(
                _logger,
                4,
                "agent",
                f"Flushed {len(valid_events)} queued events (accepted={result['accepted']}, dup={result['duplicates']})",
            )
            return result

    def submit_request(self, kind: str, subject: str, note: str = "") -> dict[str, Any]:
        """Submit a child's transparency request ('more_time' or 'unblock')."""
        resp = self._request_with_refresh(
            "POST",
            "/requests",
            json={"kind": kind, "subject": subject, "note": note},
        )
        log_flow(_logger, 5, "agent", f"Submitted child request ({kind}) for {subject}")
        return resp.json()

    async def listen_commands_ws(
        self,
        on_command: Callable[[dict[str, Any]], Awaitable[None]],
        stop_check: Callable[[], bool] | None = None,
    ) -> None:
        """Maintain persistent WebSocket /ws/agent connection using Bearer header (F-12).

        Refreshes expired access tokens once on close code 4401 / HTTP 401 so
        long-running Windows agents recover automatically after 15-minute JWT expiry.
        """
        if self.credentials is None:
            raise RuntimeError("Device is not enrolled")
        self.verify_server_pin()
        ws_base = self.server_url.replace("https://", "wss://").replace("http://", "ws://")
        ws_url = f"{ws_base}/ws/agent"
        ssl_ctx = (
            build_pinned_ssl_context(self.ca_cert_path) if ws_base.startswith("wss://") else None
        )

        for attempt in range(2):
            headers = {"Authorization": f"Bearer {self.credentials.access_token}"}
            try:
                async with websockets.connect(
                    ws_url,
                    ssl=ssl_ctx,
                    additional_headers=headers,
                ) as ws:
                    log_flow(_logger, 5, "agent", "WebSocket connected to OGK Server")
                    async for raw in ws:
                        if stop_check and stop_check():
                            break
                        cmd = json.loads(raw)
                        log_flow(_logger, 5, "agent", f"Received urgent command: {cmd.get('cmd')}")
                        if cmd.get("cmd") == "purge":
                            self.store.purge_all()
                        await on_command(cmd)
                return
            except websockets.exceptions.ConnectionClosed as exc:
                close_code = exc.rcvd.code if exc.rcvd is not None else None
                if attempt == 0 and close_code == 4401:
                    log_flow(_logger, 5, "agent", "WS access token expired (4401); refreshing JWT")
                    self.refresh_access_token()
                    continue
                raise
            except websockets.exceptions.InvalidStatus as exc:
                # ASGI/Uvicorn rejects pre-accept websocket.close(4401) as HTTP 403 on the wire.
                # Refreshing once handles 15-minute access JWT expiry; revoked devices fail refresh.
                status_code = getattr(getattr(exc, "response", None), "status_code", None)
                if attempt == 0 and status_code in (401, 403):
                    log_flow(
                        _logger,
                        5,
                        "agent",
                        f"WS handshake rejected ({status_code}); refreshing JWT",
                    )
                    self.refresh_access_token()
                    continue
                raise

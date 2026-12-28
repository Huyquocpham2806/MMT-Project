"""Unit & local-integration tests cho agent/service.py (Khoi A - Duong, Luong L1-L6)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from agent.service import (
    AgentConfig,
    LocalAgentStore,
    OGKAgentCore,
    PolicyVerificationError,
    _canonical_policy_bytes,
    build_default_policy,
)
from agent.timekeeper import VALID_EVENT_TYPES, Timekeeper

VN_TZ = timezone(timedelta(hours=7))


def _sign_policy(policy: dict[str, Any], secret_b64: str) -> dict[str, Any]:
    signed = {k: v for k, v in policy.items() if k != "hmac"}
    key = base64.urlsafe_b64decode(secret_b64.encode("ascii"))
    digest = hmac.new(key, _canonical_policy_bytes(signed), hashlib.sha256).digest()
    signed["hmac"] = base64.b64encode(digest).decode("ascii")
    return signed


def _http_json(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    payload: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=req_headers, method=method)
    try:
        with urlopen(req, timeout=3) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except HTTPError as err:
        return int(err.code), json.loads(err.read().decode("utf-8"))


class FakeSyncClient:
    """Gia lap AgentSyncClient (Huy) de kiem thu L2/L4/L5/M6 khong can mang."""

    def __init__(self, secret_b64: str, server_policy: dict[str, Any], db_path: Path) -> None:
        self.credentials = SimpleNamespace(
            device_id="dev_01",
            child_id="ch_01",
            access_token="tok_access",
            refresh_token="tok_refresh",
            secret_device=secret_b64,
        )
        self.store = LocalAgentStore(db_path)
        self.server_policy = server_policy
        self.pending_commands: list[dict[str, Any]] = []
        self.flushed_batches: list[list[dict[str, Any]]] = []
        self.submitted_requests: list[dict[str, str]] = []
        self.server_ts = "2026-11-16T01:05:00Z"

    def ping(self) -> dict[str, Any]:
        return {"status": "ok", "service": "ogk-server", "server_ts": self.server_ts}

    def heartbeat(
        self,
        local_policy_version: int,
        used_sec_today: int,
        state: str = "active",
    ) -> dict[str, Any]:
        cmds = list(self.pending_commands)
        self.pending_commands.clear()
        return {
            "policy_version": int(self.server_policy["policy_version"]),
            "server_ts": self.server_ts,
            "clock_skew_sec": 0.0,
            "commands": cmds,
        }

    def fetch_and_verify_policy(self) -> dict[str, Any]:
        self.store.save_policy(self.server_policy)
        return dict(self.server_policy)

    def queue_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int,
        policy_id: str,
    ) -> str:
        return self.store.enqueue_event(
            {
                "ts": self.server_ts,
                "device_id": self.credentials.device_id,
                "child_id": self.credentials.child_id,
                "type": event_type,
                "subject": subject,
                "duration_sec": duration_sec,
                "policy_id": policy_id,
            }
        )

    def flush_events(self, batch_size: int = 100) -> dict[str, int]:
        queued = self.store.peek_events(limit=batch_size)
        if not queued:
            return {"accepted": 0, "duplicates": 0}
        self.flushed_batches.append([item[1] for item in queued])
        self.store.delete_events([item[0] for item in queued])
        return {"accepted": len(queued), "duplicates": 0}

    def submit_request(self, kind: str, subject: str, note: str = "") -> dict[str, Any]:
        req = {"kind": kind, "subject": subject, "note": note}
        self.submitted_requests.append(req)
        return {"request_id": "req_01", **req}

    async def listen_commands_ws(self, on_command: Any, stop_check: Any = None) -> None:
        return None


def test_hmac_policy_verification_rejects_1_char_tamper_and_preserves_cache(
    tmp_path: Path,
) -> None:
    """Kich ban IT05 & L2: sua 1 ky tu trong Policy bi HMAC tu choi, cache hop le giu nguyen."""
    secret_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    pol_v1 = build_default_policy(child_id="ch_01", policy_id="pol_01", set_by="Mẹ", version=1)
    pol_v1["daily_quota_min"] = {"weekday": 60, "weekend": 90}
    pol_v1["domain_rules"]["blocked"] = ["games-01.example.test"]
    signed_v1 = _sign_policy(pol_v1, secret_b64)

    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token="test-ipc-token-123456",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        )
    )
    core.apply_policy(signed_v1, secret_device=secret_b64, require_hmac=True)
    assert core.policy_version == 1
    assert core.timekeeper.policy.weekday_quota_min == 60
    assert core.dns_engine.evaluate_domain("games-01.example.test").action == "block"

    # Tao policy v2 hop le roi sua 1 ky tu (quota 45 -> 46) giu nguyen chu ky HMAC.
    pol_v2 = dict(pol_v1)
    pol_v2["policy_version"] = 2
    pol_v2["daily_quota_min"] = {"weekday": 45, "weekend": 90}
    signed_v2 = _sign_policy(pol_v2, secret_b64)
    tampered_v2 = json.loads(json.dumps(signed_v2))
    tampered_v2["daily_quota_min"]["weekday"] = 46

    with pytest.raises(PolicyVerificationError):
        core.apply_policy(tampered_v2, secret_device=secret_b64, require_hmac=True)

    # Trang thai dang chay va SQLite cache phai giu nguyen v1.
    assert core.policy_version == 1
    assert core.timekeeper.policy.weekday_quota_min == 60
    cached = core.store.load_policy()
    assert cached is not None and cached["policy_version"] == 1

    # Khi khoi dong lai offline -> tu nap lai ban cache v1 hop le.
    core_offline = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token="test-ipc-token-123456",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        )
    )
    assert core_offline.policy_version == 1
    assert core_offline.timekeeper.policy.weekday_quota_min == 60


def test_local_ipc_http_endpoints_auth_and_tray_compatibility(tmp_path: Path) -> None:
    """Kiem tra Local IPC 127.0.0.1:47800: ca Bearer (Tuan) lan X-OGK-Local-Token (Huy)."""
    token = "ogk-local-ipc-secret-token-xyz"
    secret_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    pol = _sign_policy(build_default_policy(child_id="ch_01", version=2), secret_b64)
    sync_mock = FakeSyncClient(secret_b64, pol, tmp_path / "sync.db")

    now_mono = [500.0]
    now_utc = datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC)  # Thu 2 08:00 VN
    tk = Timekeeper(
        device_id="dev_01",
        policy=pol,
        monotonic_fn=lambda: now_mono[0],
        wall_clock_fn=lambda: now_utc,
        local_tz=VN_TZ,
    )
    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token=token,
            ipc_port=0,  # cong dong de khong dung port 47800
            enable_ipc=True,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        sync_client=sync_mock,
        timekeeper=tk,
        monotonic_fn=lambda: now_mono[0],
        wall_clock_fn=lambda: now_utc,
    )
    assert core.ipc_server is not None
    core.ipc_server.start()
    base_url = f"http://127.0.0.1:{core.ipc_server.bound_port}"

    try:
        # 1. Thieu token hoac sai token -> 401.
        code_unauth, _ = _http_json(f"{base_url}/status")
        assert code_unauth == 401
        code_bad, _ = _http_json(
            f"{base_url}/status", headers={"Authorization": "Bearer wrong-token"}
        )
        assert code_bad == 401

        # 2. GET /status bang Authorization: Bearer (dung code Tray UI cua Tuan).
        code_ok, status_body = _http_json(
            f"{base_url}/status", headers={"Authorization": f"Bearer {token}"}
        )
        assert code_ok == 200
        assert status_body["state"] == "active"
        assert status_body["remaining_min"] == pytest.approx(90.0)

        # 3. POST /idle bang X-OGK-Local-Token (dung CONTRACT.md v1.0, dung thoi gian thuc troi qua).
        now_mono[0] += 320.0
        code_idle, idle_body = _http_json(
            f"{base_url}/idle",
            method="POST",
            headers={"X-OGK-Local-Token": token},
            payload={"idle_sec": 320.0},
        )
        assert code_idle == 200
        assert idle_body["idle_sec"] == pytest.approx(320.0)

        # 4. POST /request tu Tray UI cua Tuan (more_time voi subject="" -> tu chuan hoa screen_time).
        code_req, req_body = _http_json(
            f"{base_url}/request",
            method="POST",
            headers={"Authorization": f"Bearer {token}"},
            payload={"kind": "more_time", "subject": "", "note": "Em đang làm nốt bài tập toán"},
        )
        assert code_req == 201
        assert req_body["subject"] == "screen_time"
        assert req_body["forwarded"] is True
        assert sync_mock.submitted_requests[-1]["subject"] == "screen_time"

        # Tu choi URL day du trong /request (NT2).
        code_bad_req, _ = _http_json(
            f"{base_url}/request",
            method="POST",
            headers={"X-OGK-Local-Token": token},
            payload={
                "kind": "unblock",
                "subject": "https://example.com/path",
                "note": "Mo giup em",
            },
        )
        assert code_bad_req == 400

        # 5. GET /transparency tra dung 7 truong thu thap & danh sach khong thu thap.
        code_tr, tr_body = _http_json(
            f"{base_url}/transparency", headers={"X-OGK-Local-Token": token}
        )
        assert code_tr == 200
        assert set(tr_body["collected_fields"]) == {
            "ts",
            "device_id",
            "child_id",
            "type",
            "subject",
            "duration_sec",
            "policy_id",
        }
        assert "screenshots" in tr_body["not_collected"]
        assert "keystrokes" in tr_body["not_collected"]

        # 6. Khi bi khoa may, /status phai tra ly do khoa cua timekeeper (khong tra app block cu).
        core._on_enforcement_block(
            {"subject": "game.exe", "reason": "Trò chơi ngoài giờ", "set_by": "Mẹ"}
        )
        _, st_active = _http_json(f"{base_url}/status", headers={"X-OGK-Local-Token": token})
        assert st_active["last_block"]["subject"] == "game.exe"

        core.handle_command({"cmd": "lock", "set_by": "Bố"})
        _, st_locked = _http_json(f"{base_url}/status", headers={"X-OGK-Local-Token": token})
        assert st_locked["state"] == "locked"
        assert st_locked["last_block"]["subject"] == "screen_time"
        assert st_locked["last_block"]["set_by"] == "Bố"
    finally:
        core.ipc_server.stop()


def test_sync_heartbeat_urgent_commands_and_purge_flow(tmp_path: Path) -> None:
    """Luong L2/L4/L5/M6: Heartbeat phat hien v3 -> nap nong -> chay lenh lock/add_time/purge."""
    secret_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    pol_v3 = build_default_policy(child_id="ch_01", policy_id="pol_03", set_by="Mẹ", version=3)
    pol_v3["daily_quota_min"] = {"weekday": 45, "weekend": 90}
    pol_v3["domain_rules"]["blocked"] = ["social-01.example.test"]
    signed_v3 = _sign_policy(pol_v3, secret_b64)

    sync_mock = FakeSyncClient(secret_b64, signed_v3, tmp_path / "sync.db")
    sync_mock.pending_commands.append({"id": "cmd_1", "cmd": "lock"})
    lock_calls = [0]

    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token="tok-sync-test",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        sync_client=sync_mock,
        lock_workstation_fn=lambda: lock_calls.__setitem__(0, lock_calls[0] + 1) or True,
    )

    hb = core.sync_once()
    assert hb is not None
    assert core.policy_version == 3
    assert core.timekeeper.policy.weekday_quota_min == 45
    assert core.dns_engine.evaluate_domain("social-01.example.test").action == "block"
    assert core.timekeeper.state == "locked"
    assert lock_calls[0] == 1
    # Su kien locked da duoc flush len Server voi dung 7 truong + idempotency_key.
    assert len(sync_mock.flushed_batches) == 1
    flushed_types = [ev["type"] for ev in sync_mock.flushed_batches[0]]
    assert "locked" in flushed_types
    assert all(ev["type"] in VALID_EVENT_TYPES for ev in sync_mock.flushed_batches[0])

    # Lenh +15 phut mo khoa tuc thi.
    core.handle_command({"cmd": "add_time", "minutes": 15})
    assert core.timekeeper.state == "active"

    # Lenh purge xoa sach hang doi su kien cuc bo.
    core.store.enqueue_event(
        {
            "ts": "2026-11-16T01:05:00Z",
            "device_id": "dev_01",
            "child_id": "ch_01",
            "type": "domain_query",
            "subject": "wikipedia.org",
            "duration_sec": 0,
            "policy_id": "pol_03",
        }
    )
    assert core.store.count_queued_events() == 1
    core.handle_command({"cmd": "purge"})
    assert core.store.count_queued_events() == 0
    assert sync_mock.store.count_queued_events() == 0


def test_nt1_agent_relaunches_tray_and_only_stops_when_ui_genuinely_unavailable(
    tmp_path: Path,
) -> None:
    """Chong cong tac tu huy NT1: tu khoi chay lai Tray; chi dung khi he thong khong mo duoc UI."""
    mono = [100.0]
    user_logged_in = [True]
    tray_running = [False]
    relaunch_calls = [0]

    # Truong hop 1: Tre tat Tray (hoac gui tray_visible=False) nhung Service khoi chay lai duoc -> KHONG dung!
    core_recover = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path / "recover",
            local_token="tok-nt1-recover",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=True,
            tray_grace_sec=10.0,
        ),
        monotonic_fn=lambda: mono[0],
        is_user_logged_in_fn=lambda: user_logged_in[0],
        is_tray_running_fn=lambda: tray_running[0],
        launch_tray_fn=lambda: relaunch_calls.__setitem__(0, relaunch_calls[0] + 1) or True,
    )
    core_recover.report_idle(0.0, tray_visible=False)
    assert relaunch_calls[0] == 1
    assert core_recover.stop_reason == ""
    assert core_recover.wait_until_stopped(timeout=0.05) is False

    # Truong hop 2: He thong that su khong khoi tao duoc Tray UI -> sau grace phai tu dung (NT1).
    relaunch_fail_calls = [0]
    core_fail = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path / "fail",
            local_token="tok-nt1-fail",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=True,
            tray_grace_sec=10.0,
            tray_relaunch_max_attempts=2,
        ),
        monotonic_fn=lambda: mono[0],
        is_user_logged_in_fn=lambda: user_logged_in[0],
        is_tray_running_fn=lambda: False,
        launch_tray_fn=lambda: (
            relaunch_fail_calls.__setitem__(0, relaunch_fail_calls[0] + 1) and False
        ),
    )
    assert core_fail.check_tray_transparency() is True
    mono[0] += 6.0
    assert core_fail.check_tray_transparency() is True
    mono[0] += 5.0  # tong 11s >= 10s
    assert core_fail.check_tray_transparency() is False
    assert relaunch_fail_calls[0] == 2
    assert core_fail.stop_reason == "tray_unavailable"


def test_full_agent_lifecycle_dns_block_propagates_to_ipc_status_and_event_queue(
    tmp_path: Path,
) -> None:
    """Tich hop noi bo: DNS Proxy chan ten mien -> cap nhat /status (NT4) & hang doi SQLite (L4)."""
    import socket

    from dnslib import RCODE, DNSRecord

    token = "tok-full-lifecycle-123"
    now_utc = datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC)  # Thu 2 08:00 VN
    pol = build_default_policy(child_id="ch_01", policy_id="pol_live", set_by="Mẹ", version=4)
    pol["domain_rules"]["blocked"] = ["example-games.test"]

    tk = Timekeeper(
        device_id="dev_01",
        policy=pol,
        wall_clock_fn=lambda: now_utc,
        local_tz=VN_TZ,
    )
    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token=token,
            ipc_port=0,
            dns_listen_port=0,
            enable_ipc=True,
            enable_dns_proxy=True,
            enforce_tray_presence=False,
            tick_interval_sec=0.2,
            app_scan_interval_sec=60.0,
        ),
        timekeeper=tk,
        wall_clock_fn=lambda: now_utc,
    )
    core.apply_policy(pol, persist=True)
    core.start()
    try:
        assert core.dns_server is not None and core.ipc_server is not None
        req = DNSRecord.question("play.example-games.test", "A")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(2.0)
            sock.sendto(req.pack(), ("127.0.0.1", core.dns_server.bound_port))
            raw_reply, _ = sock.recvfrom(4096)
        reply = DNSRecord.parse(raw_reply)
        assert reply.header.rcode == RCODE.NXDOMAIN

        # Tray UI goi GET /status se thay ngay ly do chan ten mien va nguoi dat luat.
        code, status = _http_json(
            f"http://127.0.0.1:{core.ipc_server.bound_port}/status",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert code == 200
        assert status["last_block"] is not None
        assert status["last_block"]["subject"] == "example-games.test"
        assert status["last_block"]["set_by"] == "Mẹ"
        assert status["last_block"]["reason"]

        # Su kien blocked_domain da duoc luu vao hang doi SQLite cuc bo.
        queued = core.store.peek_events(limit=10)
        assert any(
            ev["type"] == "blocked_domain" and ev["subject"] == "example-games.test"
            for _, ev in queued
        )
    finally:
        core.stop()


def test_reboot_clock_rollback_persists_quota_and_ipc_blocks_dns_rebinding(
    tmp_path: Path,
) -> None:
    """Chong reboot + lui dong ho reset quota va chong DNS Rebinding tren Local IPC."""
    token = "tok-hardening-test-123"
    mono1 = [100.0]
    wall1 = [datetime(2026, 11, 16, 1, 0, 0, tzinfo=UTC)]  # Thu 2 08:00 VN
    pol = build_default_policy(child_id="ch_01", policy_id="pol_h", set_by="Mẹ", version=1)
    pol["daily_quota_min"] = {"weekday": 30, "weekend": 60}

    tk1 = Timekeeper(
        device_id="dev_01",
        policy=pol,
        monotonic_fn=lambda: mono1[0],
        wall_clock_fn=lambda: wall1[0],
        local_tz=VN_TZ,
    )
    core1 = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token=token,
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        timekeeper=tk1,
        monotonic_fn=lambda: mono1[0],
        wall_clock_fn=lambda: wall1[0],
    )
    core1.apply_policy(pol, persist=True)
    # Tre dung 20 phut (1200s) roi may tat / khoi dong lai.
    mono1[0] += 1200.0
    wall1[0] += timedelta(seconds=1200)
    core1.timekeeper.tick()
    core1.stop()

    # Khoi dong lai may voi dong ho Windows bi lui ve 1 ngay truoc -> phai giu nguyen 1200s da dung.
    wall_tampered = datetime(2026, 11, 15, 1, 0, 0, tzinfo=UTC)
    tk2 = Timekeeper(
        device_id="dev_01",
        policy=pol,
        wall_clock_fn=lambda: wall_tampered,
        local_tz=VN_TZ,
    )
    core2 = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token=token,
            ipc_port=0,
            enable_ipc=True,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        timekeeper=tk2,
        wall_clock_fn=lambda: wall_tampered,
    )
    assert core2.timekeeper.used_sec_today == 1200
    assert core2.timekeeper.clock_tamper_detected is True
    assert any(ev["subject"] == "clock_tamper" for _, ev in core2.store.peek_events(limit=10))

    # Kiem tra Local IPC tu choi Host gia mao (chong DNS Rebinding tu trinh duyet).
    assert core2.ipc_server is not None
    core2.ipc_server.start()
    try:
        code_rebind, _ = _http_json(
            f"http://127.0.0.1:{core2.ipc_server.bound_port}/status",
            headers={"X-OGK-Local-Token": token, "Host": "evil.example.test"},
        )
        assert code_rebind == 401
    finally:
        core2.stop()


def test_anti_rollback_command_replay_queue_cap_idle_clamp_and_ipc_rate_limit(
    tmp_path: Path,
) -> None:
    """Chong ha cap Policy (replay v1), phat lai lenh add_time, tran dia SQLite, gia mao idle & DoS IPC."""
    secret_b64 = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
    pol_v1 = _sign_policy(
        build_default_policy(child_id="ch_01", policy_id="pol_1", set_by="Mẹ", version=1),
        secret_b64,
    )
    pol_v2 = build_default_policy(child_id="ch_01", policy_id="pol_2", set_by="Mẹ", version=2)
    pol_v2["daily_quota_min"] = {"weekday": 30, "weekend": 60}
    pol_v2 = _sign_policy(pol_v2, secret_b64)

    mono = [100.0]
    store = LocalAgentStore(tmp_path / "bounded.db", max_queue_size=10)
    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token="tok-sec-all-123",
            ipc_port=0,
            enable_ipc=True,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        store=store,
        monotonic_fn=lambda: mono[0],
        wall_clock_fn=lambda: datetime(2026, 11, 16, 2, 0, 0, tzinfo=UTC),
    )

    # 1. Policy rollback bi tu choi (du chu ky HMAC cua v1 van hop le!).
    core.apply_policy(pol_v2, secret_device=secret_b64, require_hmac=True)
    assert core.policy_version == 2
    with pytest.raises(PolicyVerificationError):
        core.apply_policy(pol_v1, secret_device=secret_b64, require_hmac=True)
    assert core.policy_version == 2

    # 2. Phat lai lenh add_time cung id chi duoc cong +15 phut dung 1 lan.
    rem_before = core.timekeeper.remaining_sec()
    core.handle_command({"id": "cmd_dup_01", "cmd": "add_time", "minutes": 15})
    core.handle_command({"id": "cmd_dup_01", "cmd": "add_time", "minutes": 15})
    assert core.timekeeper.remaining_sec() == pytest.approx(rem_before + 900.0)

    # 3. Gia mao POST /idle lan dau (9999s) va spam 50 lan trong 1 giay -> KHONG vuot duoc 3s!
    assert core.report_idle(9999.0) == pytest.approx(2.0)
    mono[0] += 1.0
    for _ in range(50):
        clamped = core.report_idle(9999.0)
    assert clamped == pytest.approx(3.0)

    # 4. Hang doi SQLite bi gioi han FIFO (khong vuot max_queue_size=10 chong tran o cung).
    for idx in range(25):
        store.enqueue_event(
            {
                "ts": "2026-11-16T01:00:00Z",
                "device_id": "dev_01",
                "child_id": "ch_01",
                "type": "domain_query",
                "subject": f"site{idx}.test",
                "duration_sec": 0,
                "policy_id": "pol_2",
            }
        )
    assert store.count_queued_events() == 10

    # 5. Chong brute-force auth va spam POST /request tren Local IPC (tra 429).
    assert core.ipc_server is not None
    core.ipc_server.start()
    base_url = f"http://127.0.0.1:{core.ipc_server.bound_port}"
    try:
        # 10 yeu cau hop le thanh cong, yeu cau thu 11 bi 429 Too Many Requests.
        for i in range(10):
            code, _ = _http_json(
                f"{base_url}/request",
                method="POST",
                headers={"X-OGK-Local-Token": "tok-sec-all-123"},
                payload={"kind": "more_time", "subject": "", "note": f"Xin them gio lan {i}"},
            )
            assert code == 201
        code_spam, _ = _http_json(
            f"{base_url}/request",
            method="POST",
            headers={"X-OGK-Local-Token": "tok-sec-all-123"},
            payload={"kind": "more_time", "subject": "", "note": "Spam lan 11"},
        )
        assert code_spam == 429

        # 20 lan sai token -> lan 21 bi khoa tam 429.
        for _ in range(20):
            code_fail, _ = _http_json(f"{base_url}/status", headers={"X-OGK-Local-Token": "wrong"})
            assert code_fail == 401
        code_locked, _ = _http_json(
            f"{base_url}/status", headers={"X-OGK-Local-Token": "tok-sec-all-123"}
        )
        assert code_locked == 429
    finally:
        core.stop()

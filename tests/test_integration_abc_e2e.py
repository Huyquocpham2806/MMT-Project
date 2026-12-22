"""End-to-end 3-way integration test wiring Khối A (AgentCore/IPC/DNS/Timekeeper),
Khối B (FastAPI Server/AgentSyncClient/HMAC/F-12/F-13), and Khối C (Dashboard/Tray/CSV)."""

from __future__ import annotations

import json
import secrets
from pathlib import Path
from urllib.request import Request, urlopen

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from fastapi.testclient import TestClient

from agent.service import AgentConfig, OGKAgentCore, PolicyVerificationError
from agent.sync import AgentSyncClient
from agent.tray.l3 import block_explanation, format_transparency
from common.schemas import default_schedule_6_11
from server.config import Settings
from server.main import create_app


@pytest.fixture()
def full_stack_app(tmp_path: Path):
    """Create FastAPI app serving real dashboard/ alongside all API routers."""
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'abc_e2e.db'}",
        jwt_secret=secrets.token_urlsafe(32),
        master_key=secrets.token_bytes(32),
        cookie_secure=False,
    )
    return create_app(settings=settings), settings


def _ipc_json(port: int, token: str, method: str, path: str, body: dict | None = None) -> dict:
    """Call Khối A LocalIPCServer using Khối C Tray dual-auth headers."""
    headers = {
        "Authorization": f"Bearer {token}",
        "X-OGK-Local-Token": token,
        "Accept": "application/json",
    }
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    req = Request(f"http://127.0.0.1:{port}{path}", method=method, headers=headers, data=data)
    with urlopen(req, timeout=3) as resp:
        assert 200 <= resp.status < 300
        return json.loads(resp.read().decode("utf-8"))


def test_dashboard_static_assets_served_with_security_headers(full_stack_app) -> None:
    app, _ = full_stack_app
    client = TestClient(app)

    for asset in (
        "/",
        "/index.html",
        "/policy.html",
        "/reports.html",
        "/styles.css",
        "/app.js",
        "/api.mjs",
        "/integration.mjs",
        "/policy.mjs",
        "/reports.mjs",
        "/controls.mjs",
        "/vendor/chart.umd.min.js",
    ):
        resp = client.get(asset)
        assert resp.status_code == 200, f"Expected 200 for {asset}, got {resp.status_code}"
        assert resp.headers.get("x-content-type-options") == "nosniff"
        assert resp.headers.get("x-frame-options") == "DENY"
        assert "default-src 'self'" in (resp.headers.get("content-security-policy") or "")


def test_full_abc_lifecycle_enroll_hmac_dns_ipc_tray_child_view_requests_and_purge(
    full_stack_app, tmp_path: Path
) -> None:
    app, _ = full_stack_app
    parent = TestClient(app)

    # 1. Parent registers & logs in (Khối B <-> Khối C CONTRACT v1.0)
    reg = parent.post(
        "/auth/register",
        json={"email": "me.an@example.test", "password": "SafeParentPass2026"},
    )
    assert reg.status_code == 201
    login = parent.post(
        "/auth/login",
        json={"email": "me.an@example.test", "password": "SafeParentPass2026"},
    )
    assert login.status_code == 200
    csrf = login.json()["csrf_token"]
    assert csrf == parent.cookies["csrf_token"]

    child_id = parent.post(
        "/children",
        json={"name": "Bé An", "age_group": "6-11"},
        headers={"X-CSRF-Token": csrf},
    ).json()["child_id"]

    # 2. Pair real AgentSyncClient (Khối B) with 8-char code
    code = parent.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    ).json()["code"]

    agent_http = TestClient(app)
    sync_client = AgentSyncClient(
        server_url="http://testserver",
        state_dir=tmp_path / "sync_state",
        http_client=agent_http,
    )
    creds = sync_client.enroll(code=code, fingerprint="hw-abc-e2e-01", hostname="WIN11-AN")
    assert creds.child_id == child_id

    # 3. Boot real OGKAgentCore (Khối A) wired to real AgentSyncClient (Khối B) + data/categories.csv (Khối C)
    categories_csv = Path(__file__).resolve().parent.parent / "data" / "categories.csv"
    assert categories_csv.is_file()
    local_token = secrets.token_urlsafe(24)

    core = OGKAgentCore(
        config=AgentConfig(
            device_id=creds.device_id,
            data_dir=tmp_path / "agent_data",
            local_token=local_token,
            categories_csv=categories_csv,
            ipc_port=0,  # ephemeral loopback port for test isolation
            enable_ipc=True,
            enable_dns_proxy=False,
            manage_system_dns=False,
        ),
        sync_client=sync_client,
        is_workstation_locked_fn=lambda: False,
        is_user_logged_in_fn=lambda: True,
        is_tray_running_fn=lambda: True,
        lock_workstation_fn=lambda: True,
        flush_dns_fn=lambda: True,
    )
    assert core.ipc_server is not None
    core.ipc_server.start()
    try:
        ipc_port = core.ipc_server.bound_port

        # 4. Parent updates policy (L2) -> Agent syncs, verifies HMAC, hot-reloads
        put_pol = parent.put(
            f"/children/{child_id}/policy",
            headers={"X-CSRF-Token": csrf},
            json={
                "age_group": "6-11",
                "set_by": "Mẹ",
                "daily_quota_min": {"weekday": 3, "weekend": 3},
                "schedule": default_schedule_6_11(),
                "warnings_min": [10, 5, 1],
                "grace_sec": 60,
                "app_rules": {"mode": "blocklist", "items": []},
                "domain_rules": {
                    "blocked": ["example-games.test"],
                    "allowed": ["wikipedia.org"],
                    "blocked_categories": ["games"],
                },
                "safesearch": True,
                "exempt": ["school.example.edu.vn", "111.gov.vn"],
                "offline": {"mode": "fail_open_limited", "after_days": 3},
            },
        )
        assert put_pol.status_code == 200
        assert put_pol.json()["policy_version"] == 2

        hb = core.sync_once()
        assert hb is not None
        assert core.policy_version == 2

        # IT05: Tampering 1 field in signed policy must fail HMAC and keep v2 intact
        tampered = dict(core._current_policy)
        tampered["grace_sec"] = 61
        with pytest.raises(PolicyVerificationError):
            core.apply_policy(tampered, require_hmac=True)
        assert core.policy_version == 2

        # 5. Khối A real DNS wire-packet path (NT6 exempt + allowed + blocked -> auto events + on_block)
        def _fake_upstream(raw_pkt: bytes) -> bytes:
            req = DNSRecord.parse(raw_pkt)
            reply = req.reply()
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("192.0.2.10"), ttl=60))
            return reply.pack()

        core.dns_engine.upstream_forward_fn = _fake_upstream
        assert core.dns_engine.evaluate_domain("111.gov.vn").action == "allow"

        allow_reply = DNSRecord.parse(
            core.dns_engine.handle_dns_packet(DNSRecord.question("wikipedia.org").pack())
        )
        assert allow_reply.header.rcode == RCODE.NOERROR

        block_reply = DNSRecord.parse(
            core.dns_engine.handle_dns_packet(
                DNSRecord.question("play.example-games.test").pack()
            )
        )
        assert block_reply.header.rcode == RCODE.NXDOMAIN

        # 6. Khối C Tray <-> Khối A LocalIPCServer (POST /idle, GET /status, GET /transparency, POST /request)
        idle_resp = _ipc_json(ipc_port, local_token, "POST", "/idle", {"idle_sec": 5.0})
        assert idle_resp["status"] == "ok"

        status_payload = _ipc_json(ipc_port, local_token, "GET", "/status")
        assert status_payload["last_block"]["subject"] == "example-games.test"
        assert status_payload["last_block"]["set_by"] == "Mẹ"
        # Khối C Tray formatter accepts Khối A block payload without error
        explained = block_explanation(status_payload["last_block"])
        assert "example-games.test" in explained and "Mẹ" in explained

        transparency_payload = _ipc_json(ipc_port, local_token, "GET", "/transparency")
        formatted_priv = format_transparency(transparency_payload)
        assert "OGK" in formatted_priv

        # Child submits "more_time" request through Tray -> LocalIPC -> OGKAgentCore -> AgentSyncClient -> Server
        req_resp = _ipc_json(
            ipc_port,
            local_token,
            "POST",
            "/request",
            {"kind": "more_time", "subject": "", "note": "Con xin thêm 15 phút làm bài tập"},
        )
        assert req_resp["status"] == "accepted"
        assert req_resp["forwarded"] is True
        assert req_resp["subject"] == "screen_time"

        # 7. Flush events (L4) & verify Parent report == Read-only Child-view report (F-13)
        core.sync_once()
        parent_report = parent.get(f"/children/{child_id}/reports?range=day").json()
        assert parent_report["blocked_count"] >= 1
        assert any(d["subject"] == "wikipedia.org" for d in parent_report["top_domains"])

        token_resp = parent.post(
            f"/children/{child_id}/child-view-token",
            headers={"X-CSRF-Token": csrf},
        )
        assert token_resp.status_code == 201
        child_token = token_resp.json()["child_view_token"]

        child_browser = TestClient(app)  # Zero cookies (credentials: 'omit')
        child_headers = {"Authorization": f"Bearer {child_token}"}
        child_today = child_browser.get(f"/child-view/{child_id}/today", headers=child_headers)
        child_audit = child_browser.get(f"/child-view/{child_id}/audit", headers=child_headers)
        assert child_today.status_code == 200
        assert child_audit.status_code == 200
        assert child_today.json() == parent_report
        assert child_audit.json() == parent.get(f"/children/{child_id}/audit").json()

        # 8. Parent sees child request & approves -> add_time delivered via heartbeat fallback -> timekeeper bonus +15m
        pending_reqs = parent.get(f"/children/{child_id}/requests").json()["requests"]
        matching = [
            r for r in pending_reqs if r["kind"] == "more_time" and r["status"] == "pending"
        ]
        assert len(matching) == 1
        req_id = matching[0]["id"]

        before_bonus = core.timekeeper._bonus_sec_today
        approve = parent.post(
            f"/requests/{req_id}/respond",
            headers={"X-CSRF-Token": csrf},
            json={"decision": "approved", "minutes": 15, "reply": "Mẹ cho thêm 15 phút"},
        )
        assert approve.status_code == 200

        core.sync_once()
        assert core.timekeeper._bonus_sec_today == before_bonus + 15 * 60

        # 9. Parent deletes all child data -> Server wipes DB & queues purge -> Agent executes purge
        del_resp = parent.delete(f"/children/{child_id}/data", headers={"X-CSRF-Token": csrf})
        assert del_resp.status_code == 200
        core.sync_once()
        assert sync_client.store.peek_events() == []
        assert parent.get(f"/children/{child_id}/reports?range=day").json()["blocked_count"] == 0
    finally:
        core.ipc_server.stop()
        sync_client.close()

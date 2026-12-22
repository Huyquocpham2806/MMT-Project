"""TDD security hardening & bugfix tests for Khối B (Server, Sync, Schemas)."""

from __future__ import annotations

import asyncio
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import agent.sync as sync_mod
from agent.sync import AgentSyncClient
from common.schemas import default_schedule_6_11
from common.tls import CertificatePinningError
from server.config import Settings, load_settings
from server.main import create_app
from server.models import CommandRecord, Device, EventRecord, Parent, PolicyRecord
from server.security import IpRateLimiter


@pytest.fixture()
def sec_app(tmp_path: Path):
    """Create an isolated FastAPI app backed by a temporary SQLite WAL database."""
    db_file = tmp_path / "hardening.db"
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{db_file}",
        jwt_secret=secrets.token_urlsafe(32),
        master_key=secrets.token_bytes(32),
        cookie_secure=False,
    )
    return create_app(settings=settings), settings


def _register_and_login(client: TestClient, email: str, password: str = "StrongPass123!") -> str:
    reg = client.post(
        "/auth/register",
        json={"email": email, "password": password, "display_name": "Mẹ An"},
    )
    assert reg.status_code == 201
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    return login.json()["csrf_token"]


def _create_child(client: TestClient, csrf: str, name: str = "Bé An") -> str:
    resp = client.post(
        "/children",
        json={"name": name, "age_group": "6-11"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp.status_code == 201
    return resp.json()["child_id"]


def _enroll_agent(
    app, parent_client: TestClient, csrf: str, child_id: str, state_dir: Path
) -> tuple[AgentSyncClient, TestClient]:
    code = parent_client.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    ).json()["code"]
    agent_http = TestClient(app)
    sync = AgentSyncClient(
        server_url="http://testserver",
        state_dir=state_dir,
        http_client=agent_http,
    )
    sync.enroll(code=code, fingerprint=f"fp-{secrets.token_hex(6)}", hostname="WIN11-TEST")
    return sync, agent_http


def test_f13_child_view_token_isolation(sec_app, tmp_path: Path) -> None:
    app, _ = sec_app
    parent_a = TestClient(app)
    parent_b = TestClient(app)
    csrf_a = _register_and_login(parent_a, "parenta@example.test")
    csrf_b = _register_and_login(parent_b, "parentb@example.test")

    child_a = _create_child(parent_a, csrf_a, "Bé A")
    child_b = _create_child(parent_b, csrf_b, "Bé B")

    # Missing CSRF must be rejected
    no_csrf = parent_a.post(f"/children/{child_a}/child-view-token")
    assert no_csrf.status_code == 403

    # Anti-IDOR: Parent B cannot mint child-view token for Parent A's child
    idor = parent_b.post(
        f"/children/{child_a}/child-view-token",
        headers={"X-CSRF-Token": csrf_b},
    )
    assert idor.status_code == 404

    # Parent A mints dedicated read-only child_view token
    issued = parent_a.post(
        f"/children/{child_a}/child-view-token",
        headers={"X-CSRF-Token": csrf_a},
    )
    assert issued.status_code == 201
    body = issued.json()
    assert body["child_id"] == child_a
    assert isinstance(body["child_view_token"], str) and len(body["child_view_token"]) > 20
    assert "expires_at" in body
    child_token = body["child_view_token"]

    # F-13: Parent cookie alone must NOT grant access to /child-view (enforces separate read-only token)
    assert parent_a.get(f"/child-view/{child_a}/today").status_code == 401
    assert parent_a.get(f"/child-view/{child_a}/audit").status_code == 401

    # Child client with ONLY Bearer child_view token (no cookies) reads own summary & audit
    child_client = TestClient(app)
    headers = {"Authorization": f"Bearer {child_token}"}
    today = child_client.get(f"/child-view/{child_a}/today", headers=headers)
    audit = child_client.get(f"/child-view/{child_a}/audit", headers=headers)
    assert today.status_code == 200
    assert audit.status_code == 200
    assert any(item["action"] == "child_view_token_issued" for item in audit.json()["items"])

    # Cannot read another child's transparency view
    assert child_client.get(f"/child-view/{child_b}/today", headers=headers).status_code == 403
    assert child_client.get(f"/child-view/{child_b}/audit", headers=headers).status_code == 403

    # Read-only child_view token cannot call parent or device APIs
    assert child_client.get("/children", headers=headers).status_code == 401
    assert child_client.get("/policy", headers=headers).status_code == 401
    assert child_client.post("/requests", json={"kind": "more_time", "subject": "quota", "note": "x"}, headers=headers).status_code == 401

    # Enrolled device token still works on its own child-view
    sync, agent_http = _enroll_agent(app, parent_a, csrf_a, child_a, tmp_path / "dev_a")
    assert sync.credentials is not None
    dev_headers = {"Authorization": f"Bearer {sync.credentials.access_token}"}
    assert agent_http.get(f"/child-view/{child_a}/today", headers=dev_headers).status_code == 200
    assert agent_http.get(f"/child-view/{child_b}/today", headers=dev_headers).status_code == 403


def test_logout_requires_csrf_and_rbac_enforces_parent_role(sec_app) -> None:
    app, _ = sec_app
    client = TestClient(app)
    csrf = _register_and_login(client, "csrfcheck@example.test")

    # Logout without CSRF must be rejected and keep session active
    bad_logout = client.post("/auth/logout")
    assert bad_logout.status_code == 403
    assert client.get("/children").status_code == 200

    # Downgrading user role to 'child_view' must block parent endpoints (RBAC)
    with app.state.session_factory() as db:
        user = db.query(Parent).filter(Parent.email == "csrfcheck@example.test").first()
        assert user is not None
        user.role = "child_view"
        db.commit()

    assert client.get("/children").status_code == 403
    assert (
        client.post(
            "/children",
            json={"name": "Nope", "age_group": "6-11"},
            headers={"X-CSRF-Token": csrf},
        ).status_code
        == 403
    )

    # Restore role and verify logout succeeds with CSRF
    with app.state.session_factory() as db:
        user = db.query(Parent).filter(Parent.email == "csrfcheck@example.test").first()
        assert user is not None
        user.role = "parent"
        db.commit()

    good_logout = client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert good_logout.status_code == 200
    assert client.get("/children").status_code == 401


def test_f12_ws_requires_bearer_header_rejects_query_and_disconnects_on_revoke(
    sec_app, tmp_path: Path
) -> None:
    app, _ = sec_app
    parent = TestClient(app)
    csrf = _register_and_login(parent, "wssec@example.test")
    child_id = _create_child(parent, csrf, "Bé WS")
    sync, _ = _enroll_agent(app, parent, csrf, child_id, tmp_path / "ws_agent")
    assert sync.credentials is not None

    # F-12: Query-string token must be rejected during handshake so JWT never leaks into logs
    with (
        pytest.raises(WebSocketDisconnect) as exc_info,
        parent.websocket_connect(f"/ws/agent?token={sync.credentials.access_token}"),
    ):
        pytest.fail("Query-string ?token= must be rejected before accept")
    assert exc_info.value.code == 4401

    # Authorization: Bearer header works and receives urgent commands
    ws_headers = {"Authorization": f"Bearer {sync.credentials.access_token}"}
    with parent.websocket_connect("/ws/agent", headers=ws_headers) as ws:
        cmd_resp = parent.post(
            f"/children/{child_id}/commands",
            json={"cmd": "lock"},
            headers={"X-CSRF-Token": csrf},
        )
        assert cmd_resp.status_code == 200
        assert cmd_resp.json()["ws_pushed"] is True
        assert ws.receive_json()["cmd"] == "lock"

        # Revoking device must immediately close the active WebSocket with 4403
        rev = parent.delete(
            f"/devices/{sync.credentials.device_id}",
            headers={"X-CSRF-Token": csrf},
        )
        assert rev.status_code == 200
        with pytest.raises(WebSocketDisconnect) as rev_exc:
            ws.receive_text()
        assert rev_exc.value.code == 4403


def test_policy_id_bounded_across_many_updates_set_by_and_it03_quota(sec_app) -> None:
    app, _ = sec_app
    parent = TestClient(app)
    csrf = _register_and_login(parent, "polbug@example.test")
    child_id = _create_child(parent, csrf, "Bé Policy")

    base_policy_id = None
    for idx in range(15):
        resp = parent.put(
            f"/children/{child_id}/policy",
            headers={"X-CSRF-Token": csrf},
            json={
                "age_group": "6-11",
                "set_by": "Bố Minh",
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
        assert resp.status_code == 200
        data = resp.json()
        assert data["policy_version"] == idx + 2
        assert data["set_by"] == "Bố Minh"
        assert data["daily_quota_min"] == {"weekday": 3, "weekend": 3}
        if base_policy_id is None:
            base_policy_id = data["policy_id"]
        else:
            assert data["policy_id"] == base_policy_id

    with app.state.session_factory() as db:
        rows = db.query(PolicyRecord).filter(PolicyRecord.child_id == child_id).all()
        assert len(rows) == 16
        assert all(len(r.id) <= 64 for r in rows)
        assert all("_v2_v3" not in r.id for r in rows)


def test_events_batch_duplicate_savepoint_and_extra_field_rejected(
    sec_app, tmp_path: Path
) -> None:
    app, _ = sec_app
    parent = TestClient(app)
    csrf = _register_and_login(parent, "evbatch@example.test")
    child_id = _create_child(parent, csrf, "Bé Events")
    sync, agent_http = _enroll_agent(app, parent, csrf, child_id, tmp_path / "ev_agent")
    assert sync.credentials is not None
    dev_headers = {"Authorization": f"Bearer {sync.credentials.access_token}"}

    # AGENTS.md constraint #1 & #4: extra non-contract fields must be rejected (422)
    extra_resp = agent_http.post(
        "/events",
        headers=dev_headers,
        json={
            "events": [
                {
                    "idempotency_key": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                    "ts": "2026-12-22T01:00:00Z",
                    "device_id": sync.credentials.device_id,
                    "child_id": child_id,
                    "type": "app_stop",
                    "subject": "notepad.exe",
                    "duration_sec": 60,
                    "policy_id": "pol_1",
                    "window_title": "Should never be accepted",
                }
            ]
        },
    )
    assert extra_resp.status_code == 422

    # Duplicate inside the SAME batch must NOT roll back earlier accepted events
    batch_resp = agent_http.post(
        "/events",
        headers=dev_headers,
        json={
            "events": [
                {
                    "idempotency_key": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1",
                    "ts": "2026-12-22T01:01:00Z",
                    "device_id": sync.credentials.device_id,
                    "child_id": child_id,
                    "type": "app_stop",
                    "subject": "notepad.exe",
                    "duration_sec": 60,
                    "policy_id": "pol_1",
                },
                {
                    "idempotency_key": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
                    "ts": "2026-12-22T01:02:00Z",
                    "device_id": sync.credentials.device_id,
                    "child_id": child_id,
                    "type": "domain_query",
                    "subject": "wikipedia.org",
                    "duration_sec": 0,
                    "policy_id": "pol_1",
                },
                {
                    "idempotency_key": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1",
                    "ts": "2026-12-22T01:01:00Z",
                    "device_id": sync.credentials.device_id,
                    "child_id": child_id,
                    "type": "app_stop",
                    "subject": "notepad.exe",
                    "duration_sec": 60,
                    "policy_id": "pol_1",
                },
                {
                    "idempotency_key": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb3",
                    "ts": "2026-12-22T01:03:00Z",
                    "device_id": sync.credentials.device_id,
                    "child_id": child_id,
                    "type": "app_stop",
                    "subject": "calc.exe",
                    "duration_sec": 120,
                    "policy_id": "pol_1",
                },
            ]
        },
    )
    assert batch_resp.status_code == 200
    assert batch_resp.json() == {"accepted": 3, "duplicates": 1}

    with app.state.session_factory() as db:
        saved = db.query(EventRecord).filter(EventRecord.child_id == child_id).all()
        assert len(saved) == 3


def test_request_cannot_be_responded_twice(sec_app, tmp_path: Path) -> None:
    app, _ = sec_app
    parent = TestClient(app)
    csrf = _register_and_login(parent, "reqdup@example.test")
    child_id = _create_child(parent, csrf, "Bé Req")
    sync, _ = _enroll_agent(app, parent, csrf, child_id, tmp_path / "req_agent")

    req_id = sync.submit_request("more_time", "screen_time", "Xin thêm 15 phút")["request_id"]
    first = parent.post(
        f"/requests/{req_id}/respond",
        json={"decision": "approved", "minutes": 15, "reply": "Đồng ý"},
        headers={"X-CSRF-Token": csrf},
    )
    assert first.status_code == 200

    second = parent.post(
        f"/requests/{req_id}/respond",
        json={"decision": "approved", "minutes": 15, "reply": "Lặp"},
        headers={"X-CSRF-Token": csrf},
    )
    assert second.status_code == 409

    with app.state.session_factory() as db:
        cmds = (
            db.query(CommandRecord)
            .filter(CommandRecord.child_id == child_id, CommandRecord.cmd == "add_time")
            .all()
        )
        assert len(cmds) == 1


def test_enroll_code_atomic_single_use_and_rate_limiter_bounded(sec_app) -> None:
    app, _ = sec_app
    parent = TestClient(app)
    csrf = _register_and_login(parent, "race@example.test")
    child_id = _create_child(parent, csrf, "Bé Race")
    code = parent.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    ).json()["code"]

    def _attempt(idx: int) -> int:
        c = TestClient(app)
        resp = c.post(
            "/enroll",
            json={"code": code, "fingerprint": f"fp-race-{idx:04d}", "hostname": f"PC-{idx}"},
        )
        return resp.status_code

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(_attempt, range(6)))

    assert statuses.count(200) == 1
    assert statuses.count(400) == 5

    with app.state.session_factory() as db:
        devs = db.query(Device).filter(Device.child_id == child_id).all()
        assert len(devs) == 1

    # IpRateLimiter must cap tracked IP buckets to prevent memory exhaustion
    limiter = IpRateLimiter(max_requests=5, window_sec=60, max_tracked_ips=10)
    for i in range(50):
        limiter.check(f"192.0.2.{i}")
    assert len(limiter._hits) <= 10


def test_security_headers_dashboard_mount_and_prod_cookie_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dash = tmp_path / "dash"
    dash.mkdir()
    (dash / "index.html").write_text("<!doctype html><title>OGK</title>", encoding="utf-8")

    settings = Settings(
        env="test",
        database_url=f"sqlite:///{tmp_path / 'hdr.db'}",
        jwt_secret=secrets.token_urlsafe(32),
        master_key=secrets.token_bytes(32),
        cookie_secure=False,
    )
    app = create_app(settings=settings, dashboard_dir=dash)
    client = TestClient(app)

    ping = client.get("/ping")
    assert ping.status_code == 200
    assert ping.headers.get("x-content-type-options") == "nosniff"
    assert ping.headers.get("x-frame-options") == "DENY"
    assert ping.headers.get("referrer-policy") == "no-referrer"
    assert "default-src 'self'" in (ping.headers.get("content-security-policy") or "")
    assert "no-store" in (ping.headers.get("cache-control") or "")

    home = client.get("/")
    assert home.status_code == 200
    assert "<title>OGK</title>" in home.text

    # Production mode must default cookie_secure=True when OGK_COOKIE_SECURE is unset
    monkeypatch.setenv("OGK_ENV", "production")
    monkeypatch.setenv("OGK_JWT_SECRET", "s" * 40)
    monkeypatch.setenv("OGK_MASTER_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    monkeypatch.delenv("OGK_COOKIE_SECURE", raising=False)
    prod_cfg = load_settings()
    assert prod_cfg.cookie_secure is True


def test_agent_sync_rest_pinning_ws_header_refresh_and_dpapi_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. DPAPI must use User/SYSTEM scope (0x01 UI_FORBIDDEN), NOT LOCAL_MACHINE (0x04)
    assert getattr(sync_mod, "DPAPI_PROTECT_FLAGS", None) == 0x01

    # 2. REST HTTPS calls must verify TLS cert pin when pinned_cert_sha256 is set
    sync = AgentSyncClient(
        server_url="https://ogk.example.test",
        state_dir=tmp_path / "pin_state",
        pinned_cert_sha256="0" * 64,
    )
    pin_calls = 0

    def _fail_pin() -> None:
        nonlocal pin_calls
        pin_calls += 1
        raise CertificatePinningError("pin mismatch")

    monkeypatch.setattr(sync, "verify_server_pin", _fail_pin)
    with pytest.raises(CertificatePinningError):
        sync.ping()
    assert pin_calls == 1
    sync.close()

    # 3. WS must send Authorization: Bearer header (no ?token= in URL) and refresh on 4401
    ws_sync = AgentSyncClient(
        server_url="http://ogk.example.test",
        state_dir=tmp_path / "ws_state",
    )
    ws_sync._save_credentials(
        sync_mod.AgentCredentials(
            device_id="dev_1",
            child_id="ch_1",
            access_token="expired-jwt",
            refresh_token="valid-refresh",
            secret_device="secret",
        )
    )

    seen_urls: list[str] = []
    seen_headers: list[dict[str, str] | None] = []
    received_cmds: list[dict] = []
    refreshed = False

    def _fake_refresh() -> None:
        nonlocal refreshed
        refreshed = True
        assert ws_sync.credentials is not None
        ws_sync.credentials.access_token = "fresh-jwt"

    class _FakeWS:
        def __init__(self, messages: list[str], fail_code: int | None = None) -> None:
            self._messages = list(messages)
            self._fail_code = fail_code

        async def __aenter__(self):
            if self._fail_code is not None:
                raise sync_mod.websockets.exceptions.ConnectionClosed(
                    sync_mod.websockets.frames.Close(self._fail_code, "expired"),
                    None,
                )
            return self

        async def __aexit__(self, *args):
            return False

        def __aiter__(self):
            return self

        async def __anext__(self):
            if not self._messages:
                raise StopAsyncIteration
            return self._messages.pop(0)

    def _fake_connect(url: str, **kwargs):
        seen_urls.append(url)
        headers = kwargs.get("additional_headers") or kwargs.get("extra_headers")
        seen_headers.append(headers)
        if len(seen_urls) == 1:
            return _FakeWS([], fail_code=4401)
        return _FakeWS(['{"id":"cmd_1","cmd":"lock"}'])

    monkeypatch.setattr(ws_sync, "refresh_access_token", _fake_refresh)
    monkeypatch.setattr(sync_mod.websockets, "connect", _fake_connect)

    async def _on_cmd(cmd: dict) -> None:
        received_cmds.append(cmd)

    asyncio.run(ws_sync.listen_commands_ws(on_command=_on_cmd))
    assert refreshed is True
    assert len(seen_urls) == 2
    assert all("?token=" not in u for u in seen_urls)
    assert seen_headers[0] == {"Authorization": "Bearer expired-jwt"}
    assert seen_headers[1] == {"Authorization": "Bearer fresh-jwt"}
    assert received_cmds == [{"id": "cmd_1", "cmd": "lock"}]
    ws_sync.close()

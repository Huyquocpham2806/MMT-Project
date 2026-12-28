"""Tests for L0 ping, L1 auth/enroll/heartbeat, L2 HMAC policy, L4 dedup, and anti-IDOR."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from agent.sync import AgentSyncClient
from common.policy_sign import sign_policy, verify_policy_hmac
from common.schemas import default_schedule_6_11
from server.config import Settings
from server.main import create_app
from server.models import EnrollCode


@pytest.fixture()
def test_app(tmp_path: Path):
    """Create an isolated FastAPI app backed by a temporary SQLite WAL database."""
    db_file = tmp_path / "test_ogk.db"
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{db_file}",
        jwt_secret=secrets.token_urlsafe(32),
        master_key=secrets.token_bytes(32),
        cookie_secure=False,
    )
    app = create_app(settings=settings)
    return app


@pytest.fixture()
def client(test_app) -> TestClient:
    """FastAPI TestClient with cookie jar."""
    return TestClient(test_app)


def _register_and_login(client: TestClient, email: str, password: str = "StrongPass123!") -> str:
    reg = client.post(
        "/auth/register",
        json={"email": email, "password": password, "display_name": "Parent Test"},
    )
    assert reg.status_code == 201
    login = client.post("/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200
    return login.json()["csrf_token"]


def test_l0_ping(client: TestClient) -> None:
    resp = client.get("/ping")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "ogk-server"
    assert "server_ts" in body


def test_l1_auth_validation_lockout_and_logout(client: TestClient) -> None:
    # Password < 10 chars must fail validation
    short = client.post(
        "/auth/register",
        json={"email": "short@example.test", "password": "short", "display_name": "P"},
    )
    assert short.status_code == 422

    csrf = _register_and_login(client, "mom@example.test", "VerySafePass99")

    # Missing CSRF token must be rejected on mutating requests
    no_csrf = client.post("/children", json={"name": "Bé An", "age_group": "6-11"})
    assert no_csrf.status_code == 403

    # Logout revokes session server-side (requires valid CSRF token)
    out = client.post("/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 200
    after_logout = client.get("/children")
    assert after_logout.status_code == 401

    # 5 failed logins trigger 15-minute lockout
    for _ in range(5):
        bad = client.post(
            "/auth/login",
            json={"email": "mom@example.test", "password": "WrongPassword!"},
        )
        assert bad.status_code == 401

    locked = client.post(
        "/auth/login",
        json={"email": "mom@example.test", "password": "VerySafePass99"},
    )
    assert locked.status_code == 423
    assert csrf


def test_idor_protection_between_parents(test_app) -> None:
    client_a = TestClient(test_app)
    client_b = TestClient(test_app)

    csrf_a = _register_and_login(client_a, "parenta@example.test")
    csrf_b = _register_and_login(client_b, "parentb@example.test")

    created = client_a.post(
        "/children",
        json={"name": "Child A", "age_group": "6-11"},
        headers={"X-CSRF-Token": csrf_a},
    )
    assert created.status_code == 201
    child_a_id = created.json()["child_id"]

    # Parent B must not access Parent A's child, policy, or enroll code
    assert client_b.get(f"/children/{child_a_id}/policy").status_code == 404
    assert (
        client_b.post(
            "/enroll/code",
            json={"child_id": child_a_id},
            headers={"X-CSRF-Token": csrf_b},
        ).status_code
        == 404
    )


def test_l1_enroll_code_expiry_reuse_and_agent_sync(test_app, tmp_path: Path) -> None:
    parent_client = TestClient(test_app)
    csrf = _register_and_login(parent_client, "dad@example.test")

    child_resp = parent_client.post(
        "/children",
        json={"name": "Minh", "age_group": "6-11"},
        headers={"X-CSRF-Token": csrf},
    )
    child_id = child_resp.json()["child_id"]

    code_resp = parent_client.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    )
    assert code_resp.status_code == 201
    code = code_resp.json()["code"]
    assert len(code) == 8

    # Expired code must be rejected
    exp_resp = parent_client.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    )
    expired_code = exp_resp.json()["code"]
    with test_app.state.session_factory() as db:
        row = db.query(EnrollCode).filter(EnrollCode.code == expired_code).first()
        assert row is not None
        row.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        db.commit()

    bad_exp = parent_client.post(
        "/enroll",
        json={"code": expired_code, "fingerprint": "fp-12345678", "hostname": "PC-CON"},
    )
    assert bad_exp.status_code == 400

    # Real AgentSyncClient pairing + ping + heartbeat + HMAC policy fetch
    agent_http = TestClient(test_app)
    sync = AgentSyncClient(
        server_url="http://testserver",
        state_dir=tmp_path / "agent_state",
        http_client=agent_http,
    )
    assert sync.ping()["status"] == "ok"
    creds = sync.enroll(code=code, fingerprint="hw-fp-998877", hostname="WIN11-KID")
    assert creds.child_id == child_id

    # Reusing the same 8-char code must fail
    reuse = parent_client.post(
        "/enroll",
        json={"code": code, "fingerprint": "fp-other-123", "hostname": "OTHER"},
    )
    assert reuse.status_code == 400

    hb = sync.heartbeat(local_policy_version=0, used_sec_today=120, state="active")
    assert hb["policy_version"] == 1
    assert "server_ts" in hb

    sync.queue_event("app_start", "chrome.exe", 0, "pol_test")
    sync.queue_event("domain_query", "wikipedia.org", 0, "pol_test")
    sync.flush_events()
    devices = parent_client.get("/devices").json()["devices"]
    assert len(devices) == 1
    assert devices[0]["device_id"] == creds.device_id
    assert devices[0]["online"] is True
    assert devices[0]["state"] == "active"
    assert devices[0]["used_sec_today"] == 120
    assert devices[0]["recent_apps"] == ["chrome.exe"]
    assert devices[0]["recent_domains"] == ["wikipedia.org"]

    policy = sync.fetch_and_verify_policy()
    assert policy["policy_version"] == 1
    assert sync.store.load_policy()["policy_version"] == 1

    # Tampering 1 character must fail HMAC verification
    tampered = dict(policy)
    tampered["grace_sec"] = policy["grace_sec"] + 1
    assert verify_policy_hmac(tampered, creds.secret_device) is False
    assert sign_policy(policy, creds.secret_device) == policy["hmac"]

    # Revoking device immediately rejects subsequent heartbeat
    rev = parent_client.delete(
        f"/devices/{creds.device_id}",
        headers={"X-CSRF-Token": csrf},
    )
    assert rev.status_code == 200
    with pytest.raises(httpx.HTTPStatusError) as exc_info:
        sync.heartbeat(local_policy_version=1, used_sec_today=180, state="active")
    assert exc_info.value.response.status_code == 401


def test_l2_policy_update_and_l4_event_dedup_and_url_rejection(test_app, tmp_path: Path) -> None:
    parent_client = TestClient(test_app)
    csrf = _register_and_login(parent_client, "mom2@example.test")
    child_id = parent_client.post(
        "/children",
        json={"name": "Lan", "age_group": "6-11"},
        headers={"X-CSRF-Token": csrf},
    ).json()["child_id"]

    # Update policy -> version becomes 2 & audit recorded
    put_pol = parent_client.put(
        f"/children/{child_id}/policy",
        json={
            "age_group": "6-11",
            "daily_quota_min": {"weekday": 60, "weekend": 90},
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
        headers={"X-CSRF-Token": csrf},
    )
    assert put_pol.status_code == 200
    assert put_pol.json()["policy_version"] == 2

    audit = parent_client.get(f"/children/{child_id}/audit").json()["items"]
    assert any(item["action"] == "policy_updated" for item in audit)

    # Enroll device and upload events
    code = parent_client.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    ).json()["code"]
    agent_http = TestClient(test_app)
    sync = AgentSyncClient(
        server_url="http://testserver",
        state_dir=tmp_path / "agent_state2",
        http_client=agent_http,
    )
    creds = sync.enroll(code=code, fingerprint="fp-22334455", hostname="WIN10-LAN")

    # Full URL in subject must be rejected with HTTP 422
    bad_ev = agent_http.post(
        "/events",
        headers={"Authorization": f"Bearer {creds.access_token}"},
        json={
            "events": [
                {
                    "idempotency_key": "11111111-1111-4111-8111-111111111111",
                    "ts": "2026-11-21T10:00:00Z",
                    "device_id": creds.device_id,
                    "child_id": child_id,
                    "type": "domain_query",
                    "subject": "https://example.com/secret/page?q=1",
                    "duration_sec": 10,
                    "policy_id": "pol_1",
                }
            ]
        },
    )
    assert bad_ev.status_code == 422

    # Duplicate idempotency_key must not double-count
    ev_payload = {
        "events": [
            {
                "idempotency_key": "22222222-2222-4222-8222-222222222222",
                "ts": "2026-11-21T10:05:00Z",
                "device_id": creds.device_id,
                "child_id": child_id,
                "type": "app_stop",
                "subject": "notepad.exe",
                "duration_sec": 300,
                "policy_id": "pol_1",
            }
        ]
    }
    first = agent_http.post(
        "/events",
        headers={"Authorization": f"Bearer {creds.access_token}"},
        json=ev_payload,
    )
    second = agent_http.post(
        "/events",
        headers={"Authorization": f"Bearer {creds.access_token}"},
        json=ev_payload,
    )
    assert first.json() == {"accepted": 1, "duplicates": 0}
    assert second.json() == {"accepted": 0, "duplicates": 1}

    # Offline SQLite queue & flush via AgentSyncClient
    sync.queue_event("domain_query", "wikipedia.org", 0, "pol_1")
    flushed = sync.flush_events()
    assert flushed == {"accepted": 1, "duplicates": 0}
    assert sync.store.peek_events() == []

    # L5 WebSocket urgent command delivery (authenticated via Authorization Bearer header)
    with parent_client.websocket_connect(
        "/ws/agent", headers={"Authorization": f"Bearer {creds.access_token}"}
    ) as ws:
        cmd_resp = parent_client.post(
            f"/children/{child_id}/commands",
            json={"cmd": "lock"},
            headers={"X-CSRF-Token": csrf},
        )
        assert cmd_resp.status_code == 200
        assert cmd_resp.json()["ws_pushed"] is True
        pushed = ws.receive_json()
        assert pushed["cmd"] == "lock"

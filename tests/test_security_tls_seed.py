"""Tests for TLS cert pinning, demo seeding, 90-day retention, child requests, and purge."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi.testclient import TestClient

from agent.sync import AgentSyncClient
from common.tls import (
    CertificatePinningError,
    cert_pem_sha256_hex,
    generate_lab_tls_bundle,
    verify_pinned_cert_der,
)
from server.config import Settings
from server.main import create_app
from server.models import EventRecord
from server.routes_realtime import purge_expired_events
from server.seed import seed_demo_data


@pytest.fixture()
def app_and_settings(tmp_path: Path):
    db_file = tmp_path / "sec_test.db"
    settings = Settings(
        env="test",
        database_url=f"sqlite:///{db_file}",
        jwt_secret=secrets.token_urlsafe(32),
        master_key=secrets.token_bytes(32),
        cookie_secure=False,
    )
    app = create_app(settings=settings)
    return app, settings


def test_tls_lab_bundle_and_certificate_pinning(tmp_path: Path) -> None:
    bundle = generate_lab_tls_bundle(tmp_path / "certs", common_name="localhost")
    srv_cert_path = Path(bundle["server_cert"])
    ca_cert_path = Path(bundle["ca_cert"])
    assert srv_cert_path.exists()
    assert ca_cert_path.exists()

    cert = x509.load_pem_x509_certificate(srv_cert_path.read_bytes())
    der_bytes = cert.public_bytes(serialization.Encoding.DER)

    # Exact SHA-256 pin passes
    assert cert_pem_sha256_hex(srv_cert_path) == bundle["pinned_sha256"]
    verify_pinned_cert_der(der_bytes, bundle["pinned_sha256"])

    # Mismatched pin must fail immediately
    with pytest.raises(CertificatePinningError):
        verify_pinned_cert_der(der_bytes, "0" * 64)


def test_seed_demo_data_idempotent_and_reports_parity(app_and_settings) -> None:
    app, settings = app_and_settings
    with app.state.session_factory() as db:
        first = seed_demo_data(db, settings, demo_password="DemoPassword123!")
        second = seed_demo_data(db, settings, demo_password="DemoPassword123!")

    assert first["status"] == "seeded"
    assert second["status"] == "already_seeded"

    client = TestClient(app)
    login = client.post(
        "/auth/login",
        json={"email": "phuhuynh@ogk.test", "password": "DemoPassword123!"},
    )
    assert login.status_code == 200
    rep = client.get(f"/children/{first['child_id']}/reports?range=week")
    assert rep.status_code == 200
    assert rep.json()["total_min"] > 0
    assert rep.json()["blocked_count"] == 1


def test_retention_90_days_child_request_and_data_purge(app_and_settings, tmp_path: Path) -> None:
    app, settings = app_and_settings
    client = TestClient(app)
    client.post(
        "/auth/register",
        json={"email": "p@example.test", "password": "Password12345", "display_name": "Bố"},
    )
    csrf = client.post(
        "/auth/login",
        json={"email": "p@example.test", "password": "Password12345"},
    ).json()["csrf_token"]
    child_id = client.post(
        "/children",
        json={"name": "Nam", "age_group": "6-11"},
        headers={"X-CSRF-Token": csrf},
    ).json()["child_id"]

    code = client.post(
        "/enroll/code",
        json={"child_id": child_id},
        headers={"X-CSRF-Token": csrf},
    ).json()["code"]
    agent_http = TestClient(app)
    sync = AgentSyncClient(
        server_url="http://testserver",
        state_dir=tmp_path / "agent_state",
        http_client=agent_http,
    )
    creds = sync.enroll(code=code, fingerprint="fp-test-90d", hostname="PC-NAM")

    # Insert 91-day-old event and 10-day-old event, then run retention purge
    now = datetime.now(UTC)
    with app.state.session_factory() as db:
        db.add(
            EventRecord(
                idempotency_key=str(uuid.uuid4()),
                ts=now - timedelta(days=91),
                device_id=creds.device_id,
                child_id=child_id,
                type="app_stop",
                subject="old.exe",
                duration_sec=100,
                policy_id="pol_1",
            )
        )
        db.add(
            EventRecord(
                idempotency_key=str(uuid.uuid4()),
                ts=now - timedelta(days=10),
                device_id=creds.device_id,
                child_id=child_id,
                type="app_stop",
                subject="recent.exe",
                duration_sec=200,
                policy_id="pol_1",
            )
        )
        db.commit()
        deleted = purge_expired_events(db, settings.retention_days)
        remaining = db.query(EventRecord).filter(EventRecord.child_id == child_id).all()

    assert deleted == 1
    assert len(remaining) == 1
    assert remaining[0].subject == "recent.exe"

    # Child submits more_time request, parent approves -> WS pushes add_time
    req_resp = sync.submit_request("more_time", "quota", "Con làm nốt bài tập toán")
    req_id = req_resp["request_id"]
    with client.websocket_connect(
        "/ws/agent", headers={"Authorization": f"Bearer {creds.access_token}"}
    ) as ws:
        approve = client.post(
            f"/requests/{req_id}/respond",
            json={"decision": "approved", "minutes": 15, "reply": "Đồng ý 15 phút"},
            headers={"X-CSRF-Token": csrf},
        )
        assert approve.status_code == 200
        ws_msg = ws.receive_json()
        assert ws_msg["cmd"] == "add_time"
        assert ws_msg["minutes"] == 15

        # Parent purges all child data -> deletes DB events + pushes WS purge
        purge_resp = client.delete(
            f"/children/{child_id}/data",
            headers={"X-CSRF-Token": csrf},
        )
        assert purge_resp.status_code == 200
        assert purge_resp.json()["deleted_events"] == 1
        purge_msg = ws.receive_json()
        assert purge_msg["cmd"] == "purge"

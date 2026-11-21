"""Idempotent demo data seeder for OGK Server (safe test data only)."""

from __future__ import annotations

import json
import os
import secrets
import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from common.logging_cfg import get_logger, log_flow
from common.schemas import build_default_policy
from server.config import Settings, load_settings
from server.db import Base, create_db_engine, create_session_factory
from server.models import AuditLog, Child, Device, EventRecord, Parent, PolicyRecord
from server.security import encrypt_secret, hash_password, sha256_hex

_logger = get_logger("ogk.server.seed")


def seed_demo_data(
    db: Session,
    settings: Settings,
    demo_email: str = "phuhuynh@ogk.test",
    demo_password: str | None = None,
) -> dict[str, str]:
    """Seed one demo parent, child, device, policy v1, and safe sample events."""
    existing = db.query(Parent).filter(Parent.email == demo_email).first()
    if existing is not None:
        child = db.query(Child).filter(Child.parent_id == existing.id).first()
        return {
            "parent_id": existing.id,
            "child_id": child.id if child else "",
            "email": existing.email,
            "status": "already_seeded",
        }

    password = demo_password or os.environ.get("OGK_DEMO_PASSWORD", "").strip()
    if not password:
        password = secrets.token_urlsafe(12)
        log_flow(
            _logger,
            0,
            "server",
            "OGK_DEMO_PASSWORD not set; generated random one-time demo password",
        )

    parent_id = "par_demo01"
    child_id = "ch_demo01"
    device_id = "dev_demo01"
    policy_id = "pol_demo01"

    parent = Parent(
        id=parent_id,
        email=demo_email,
        password_hash=hash_password(password),
        display_name="Phụ huynh Demo",
        role="parent",
    )
    child = Child(id=child_id, parent_id=parent_id, name="Bé Minh", age_group="6-11")

    db.add(parent)
    db.flush()
    db.add(child)
    db.flush()

    pol = build_default_policy(policy_id=policy_id, child_id=child_id, set_by=parent.display_name)
    pol["app_rules"]["items"] = [
        {"name": "game-demo.exe", "sha256": "0" * 64, "reason": "Trò chơi ngoài giờ học"}
    ]
    pol["domain_rules"]["blocked"] = ["example-games.test"]
    db.add(
        PolicyRecord(
            id=policy_id,
            child_id=child_id,
            version=1,
            policy_json=json.dumps(pol, ensure_ascii=False),
            hmac="",
            set_by=parent.display_name,
        )
    )

    demo_secret = os.environ.get("OGK_DEMO_DEVICE_SECRET", "") or secrets.token_urlsafe(32)
    db.add(
        Device(
            id=device_id,
            parent_id=parent_id,
            child_id=child_id,
            fingerprint="demo-win11-fp",
            hostname="WIN11-MINH-DEMO",
            secret_hash=sha256_hex(demo_secret),
            secret_enc=encrypt_secret(demo_secret, settings.master_key),
            refresh_token_hash=sha256_hex(secrets.token_urlsafe(16)),
            policy_version=1,
            used_sec_today=1500,
            state="active",
            last_seen_at=datetime.now(UTC),
        )
    )
    db.flush()

    now = datetime.now(UTC)
    sample_events = [
        ("app_stop", "wordpad.exe", 900, 0),
        ("app_stop", "chrome.exe", 600, 0),
        ("domain_query", "wikipedia.org", 0, 0),
        ("domain_query", "school.example.edu.vn", 0, 0),
        ("blocked_domain", "example-games.test", 0, 0),
        ("app_stop", "mspaint.exe", 1200, 1),
    ]
    for ev_type, subject, dur, days_ago in sample_events:
        db.add(
            EventRecord(
                idempotency_key=str(uuid.uuid4()),
                ts=now - timedelta(days=days_ago, minutes=10),
                device_id=device_id,
                child_id=child_id,
                type=ev_type,
                subject=subject,
                duration_sec=dur,
                policy_id=policy_id,
            )
        )

    db.add(
        AuditLog(
            id="aud_demo01",
            child_id=child_id,
            who=parent.display_name,
            action="device_enrolled_consent",
            ip="127.0.0.1",
            new_val="WIN11-MINH-DEMO",
        )
    )
    db.commit()
    log_flow(_logger, 0, "server", f"Seeded demo account {demo_email} and child {child_id}")
    return {"parent_id": parent_id, "child_id": child_id, "email": demo_email, "status": "seeded"}


if __name__ == "__main__":
    cfg = load_settings()
    engine = create_db_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    SessionLocal = create_session_factory(engine)
    with SessionLocal() as session:
        seed_demo_data(session, cfg)

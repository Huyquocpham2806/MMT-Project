"""L2 policy management, HMAC-SHA256 signing, and two-way audit log routes."""

from __future__ import annotations

import json
import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from common.logging_cfg import get_logger, log_flow
from common.policy_sign import sign_policy
from common.schemas import PolicyUpdateInput
from server.config import Settings
from server.deps import (
    get_db,
    get_settings,
    record_audit,
    require_child_view_access,
    require_device,
    require_parent_read,
    require_parent_write,
)
from server.models import AuditLog, Device, Parent, PolicyRecord, utc_now
from server.routes_realtime import ws_manager
from server.security import decrypt_secret, ensure_utc, get_owned_child

router = APIRouter()
_logger = get_logger("ogk.server.policy")


def _latest_policy_record(db: Session, child_id: str) -> PolicyRecord | None:
    """Return the highest-version PolicyRecord for a child."""
    return (
        db.query(PolicyRecord)
        .filter(PolicyRecord.child_id == child_id)
        .order_by(PolicyRecord.version.desc())
        .first()
    )


@router.put("/children/{child_id}/policy")
async def update_policy(
    child_id: str,
    body: PolicyUpdateInput,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
) -> dict:
    """Save a new policy version, increment policy_version, and record Audit Log."""
    child = get_owned_child(db, child_id, user)
    current = _latest_policy_record(db, child.id)
    next_version = (current.version if current else 0) + 1
    if current is not None:
        current_payload = json.loads(current.policy_json)
        base_policy_id = str(current_payload.get("policy_id") or current.id).split(":v")[0]
    else:
        base_policy_id = f"pol_{secrets.token_hex(6)}"

    actor = (body.set_by or "").strip() or user.display_name
    payload_data = body.model_dump(exclude={"set_by"})
    dom_rules = payload_data.get("domain_rules")
    if isinstance(dom_rules, dict):
        blocked_norm = [
            str(d).strip().lower().rstrip(".")
            for d in (dom_rules.get("blocked") or [])
            if str(d).strip()
        ]
        blocked_set = set(blocked_norm)
        # Khi phu huynh chu dong dat mot ten mien vao danh sach chan (vi du chan lai
        # tiktok.com sau khi da tung mo chan), tu dong go trung khop khoi danh sach allowed
        # de luat chan moi co hieu luc ngay (van giu nguyen ngoai le subdomain khac ten).
        allowed_norm = [
            str(d).strip().lower().rstrip(".")
            for d in (dom_rules.get("allowed") or [])
            if str(d).strip() and str(d).strip().lower().rstrip(".") not in blocked_set
        ]
        dom_rules["blocked"] = list(dict.fromkeys(blocked_norm))
        dom_rules["allowed"] = list(dict.fromkeys(allowed_norm))

    policy_dict = {
        "policy_id": base_policy_id,
        "policy_version": next_version,
        "child_id": child.id,
        "age_group": body.age_group,
        "set_by": actor,
        "set_at": utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
        **payload_data,
    }

    old_summary = f"v{current.version}" if current else "none"
    new_summary = (
        f"v{next_version} quota={body.daily_quota_min.weekday}/{body.daily_quota_min.weekend}m "
        f"safesearch={body.safesearch}"
    )

    db.add(
        PolicyRecord(
            id=f"{base_policy_id}:v{next_version}",
            child_id=child.id,
            version=next_version,
            policy_json=json.dumps(policy_dict, ensure_ascii=False),
            hmac="",
            set_by=actor,
        )
    )
    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=child.id,
        who=actor,
        action="policy_updated",
        ip=client_ip,
        old_val=old_summary,
        new_val=new_summary,
    )
    db.commit()
    await ws_manager.push_to_child(
        child.id,
        {"id": f"sync_{next_version}_{secrets.token_hex(4)}", "cmd": "sync_policy"},
    )
    log_flow(_logger, 2, "server", f"Policy {child.id} updated to v{next_version} by {user.id}")
    return policy_dict


@router.get("/children/{child_id}/policy")
def get_child_policy_parent(
    child_id: str,
    user: Parent = Depends(require_parent_read),
    db: Session = Depends(get_db),
) -> dict:
    """Return latest policy JSON for a child owned by authenticated parent."""
    child = get_owned_child(db, child_id, user)
    record = _latest_policy_record(db, child.id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
    return json.loads(record.policy_json)


@router.get("/policy")
def get_signed_policy_for_device(
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Return latest policy signed with HMAC-SHA256 using this device's secret."""
    record = _latest_policy_record(db, device.child_id)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    policy_obj = json.loads(record.policy_json)
    secret_device = decrypt_secret(device.secret_enc, settings.master_key)
    policy_obj["hmac"] = sign_policy(policy_obj, secret_device)
    log_flow(
        _logger,
        2,
        "server",
        f"Signed policy v{record.version} served to device {device.id}",
    )
    return policy_obj


def _fetch_audit_items(db: Session, child_id: str) -> list[dict]:
    """Query immutable audit entries for a child ordered newest first."""
    rows = (
        db.query(AuditLog)
        .filter(AuditLog.child_id == child_id)
        .order_by(AuditLog.at.desc())
        .limit(200)
        .all()
    )
    return [
        {
            "id": r.id,
            "who": r.who,
            "action": r.action,
            "at": ensure_utc(r.at).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ip": r.ip,
            "old_val": r.old_val,
            "new_val": r.new_val,
        }
        for r in rows
    ]


@router.get("/children/{child_id}/audit")
def get_audit_parent(
    child_id: str,
    user: Parent = Depends(require_parent_read),
    db: Session = Depends(get_db),
) -> dict[str, list[dict]]:
    """Return audit log for parent dashboard (anti-IDOR checked)."""
    child = get_owned_child(db, child_id, user)
    return {"items": _fetch_audit_items(db, child.id)}


@router.get("/child-view/{child_id}/audit")
def get_audit_child_view(
    child_id: str = Depends(require_child_view_access),
    db: Session = Depends(get_db),
) -> dict[str, list[dict]]:
    """Return the exact same audit trail to read-only child_view or enrolled device (NT5, F-13)."""
    return {"items": _fetch_audit_items(db, child_id)}

"""L1 device pairing (8-char code), token refresh, device listing, and 60s heartbeat."""

from __future__ import annotations

import base64
import secrets
import socket
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from common.logging_cfg import get_logger, log_flow
from common.schemas import (
    CommandItem,
    EnrollCodeRequest,
    EnrollRequest,
    EnrollResponse,
    HeartbeatRequest,
    HeartbeatResponse,
    TokenRefreshRequest,
)
from server.config import Settings
from server.deps import (
    get_db,
    get_settings,
    record_audit,
    require_device,
    require_parent_read,
    require_parent_write,
)
from server.models import (
    CommandRecord,
    Device,
    EnrollCode,
    EventRecord,
    Parent,
    PolicyRecord,
    utc_now,
)
from server.routes_realtime import ws_manager
from server.security import (
    IpRateLimiter,
    create_jwt,
    decode_jwt,
    encrypt_secret,
    ensure_utc,
    get_owned_child,
    get_owned_device,
    sha256_hex,
)

router = APIRouter()
_logger = get_logger("ogk.server.devices")
_enroll_limiter = IpRateLimiter(max_requests=15, window_sec=60)
_refresh_limiter = IpRateLimiter(max_requests=30, window_sec=60)
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def _issue_device_tokens(device: Device, settings: Settings) -> tuple[str, str]:
    """Mint short-lived access JWT (15m) and long-lived refresh JWT (30d)."""
    access = create_jwt(
        subject=device.id,
        token_type="device_access",
        extra_claims={"child_id": device.child_id, "parent_id": device.parent_id},
        settings=settings,
        ttl=timedelta(minutes=settings.access_token_ttl_min),
    )
    refresh = create_jwt(
        subject=device.id,
        token_type="device_refresh",
        extra_claims={"child_id": device.child_id},
        settings=settings,
        ttl=timedelta(days=settings.refresh_token_ttl_days),
    )
    return access, refresh


def _detect_lan_url(request: Request) -> str:
    """Detect a LAN-reachable server URL for copy-paste Agent pairing commands."""
    scheme = request.url.scheme or "http"
    host = request.url.hostname or "127.0.0.1"
    port = request.url.port
    if host in ("127.0.0.1", "localhost", "0.0.0.0", "testserver"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("8.8.8.8", 80))
                detected = probe.getsockname()[0]
                if detected and not detected.startswith("127."):
                    host = detected
        except OSError:
            pass
    default_port = 443 if scheme == "https" else 80
    if port and port != default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


@router.post("/enroll/code", status_code=status.HTTP_201_CREATED)
def generate_enroll_code(
    body: EnrollCodeRequest,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Generate a single-use 8-character pairing code expiring in 10 minutes."""
    child = get_owned_child(db, body.child_id, user)
    code = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(8))
    expires_at = utc_now() + timedelta(minutes=settings.enroll_code_ttl_min)

    db.add(
        EnrollCode(
            code=code,
            parent_id=user.id,
            child_id=child.id,
            expires_at=expires_at,
        )
    )
    db.commit()
    log_flow(_logger, 1, "server", f"Issued enroll code for child {child.id}")
    return {
        "code": code,
        "child_id": child.id,
        "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "server_lan_url": _detect_lan_url(request),
    }


@router.post("/enroll", response_model=EnrollResponse)
def enroll_device(
    body: EnrollRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> EnrollResponse:
    """Pair a Windows device using an 8-char code and return credentials + device secret."""
    client_ip = request.client.host if request.client else "unknown"
    limiter = getattr(request.app.state, "enroll_limiter", _enroll_limiter)
    limiter.check(client_ip)

    normalized_code = body.code.strip().upper()
    now = utc_now()

    # Atomic single-use claim: executing conditional UPDATE first forces SQLite to
    # serialize concurrent /enroll requests before reading, closing the TOCTOU window
    # where two devices could pair with the same 8-char code.
    claimed = (
        db.query(EnrollCode)
        .filter(
            EnrollCode.code == normalized_code,
            EnrollCode.used_at.is_(None),
            EnrollCode.expires_at > now,
        )
        .update({"used_at": now}, synchronize_session=False)
    )
    if claimed != 1:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enrollment code is invalid, expired, or already used",
        )

    record = db.query(EnrollCode).filter(EnrollCode.code == normalized_code).first()
    if record is None or ensure_utc(record.expires_at) <= now:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Enrollment code is invalid, expired, or already used",
        )

    device_id = f"dev_{secrets.token_hex(6)}"
    secret_device = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")

    device = Device(
        id=device_id,
        parent_id=record.parent_id,
        child_id=record.child_id,
        fingerprint=body.fingerprint.strip(),
        hostname=body.hostname.strip(),
        secret_hash=sha256_hex(secret_device),
        secret_enc=encrypt_secret(secret_device, settings.master_key),
        refresh_token_hash="",
        last_seen_at=now,
    )
    access_token, refresh_token = _issue_device_tokens(device, settings)
    device.refresh_token_hash = sha256_hex(refresh_token)

    latest_ver = (
        db.query(func.max(PolicyRecord.version))
        .filter(PolicyRecord.child_id == record.child_id)
        .scalar()
        or 0
    )

    db.add(device)
    record_audit(
        db,
        child_id=record.child_id,
        who=f"parent:{record.parent_id}",
        action="device_enrolled_consent",
        ip=client_ip,
        new_val=f"{device_id} ({device.hostname})",
    )
    db.commit()
    log_flow(
        _logger,
        1,
        "server",
        f"Device {device_id} enrolled for child {record.child_id}, audit recorded",
    )
    return EnrollResponse(
        device_id=device_id,
        child_id=record.child_id,
        access_token=access_token,
        refresh_token=refresh_token,
        secret_device=secret_device,
        policy_version=latest_ver,
    )


@router.post("/token/refresh")
def refresh_device_token(
    body: TokenRefreshRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Rotate device access and refresh tokens when access token expires."""
    client_ip = request.client.host if request.client else "unknown"
    limiter = getattr(request.app.state, "refresh_limiter", _refresh_limiter)
    limiter.check(client_ip)
    payload = decode_jwt(body.refresh_token, expected_type="device_refresh", settings=settings)
    device_id = payload.get("sub")
    device = db.query(Device).filter(Device.id == device_id, Device.revoked.is_(False)).first()
    if device is None or device.refresh_token_hash != sha256_hex(body.refresh_token):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token"
        )

    access_token, new_refresh = _issue_device_tokens(device, settings)
    device.refresh_token_hash = sha256_hex(new_refresh)
    db.commit()
    return {"access_token": access_token, "refresh_token": new_refresh}


@router.get("/devices")
def list_devices(
    user: Parent = Depends(require_parent_read),
    db: Session = Depends(get_db),
) -> dict[str, list[dict]]:
    """List all devices belonging to the authenticated parent with live status & recent subjects."""
    query = db.query(Device)
    if user.role != "admin":
        query = query.filter(Device.parent_id == user.id)
    devices = query.all()

    now = utc_now()
    online_cutoff = now - timedelta(seconds=150)
    app_cutoff = now - timedelta(minutes=5)
    domain_cutoff = now - timedelta(minutes=10)
    device_ids = [d.id for d in devices if not d.revoked]

    recent_apps_map: dict[str, list[str]] = {did: [] for did in device_ids}
    recent_domains_map: dict[str, list[str]] = {did: [] for did in device_ids}
    if device_ids:
        recent_rows = (
            db.query(EventRecord.device_id, EventRecord.type, EventRecord.subject, EventRecord.ts)
            .filter(
                EventRecord.device_id.in_(device_ids),
                EventRecord.ts >= domain_cutoff,
                EventRecord.type.in_(("app_start", "app_stop", "domain_query")),
            )
            .order_by(EventRecord.ts.desc(), EventRecord.id.desc())
            .limit(400)
            .all()
        )
        for dev_id, ev_type, subject, ev_ts in recent_rows:
            if ev_type in ("app_start", "app_stop") and ensure_utc(ev_ts) >= app_cutoff:
                bucket = recent_apps_map[dev_id]
                if subject not in bucket and len(bucket) < 6:
                    bucket.append(subject)
            elif ev_type == "domain_query":
                bucket = recent_domains_map[dev_id]
                if subject not in bucket and len(bucket) < 6:
                    bucket.append(subject)

    return {
        "devices": [
            {
                "device_id": d.id,
                "child_id": d.child_id,
                "hostname": d.hostname,
                "online": (
                    not d.revoked
                    and d.last_seen_at is not None
                    and ensure_utc(d.last_seen_at) >= online_cutoff
                ),
                "last_seen_at": (
                    ensure_utc(d.last_seen_at).strftime("%Y-%m-%dT%H:%M:%SZ")
                    if d.last_seen_at
                    else None
                ),
                "policy_version": d.policy_version,
                "used_sec_today": d.used_sec_today,
                "state": d.state,
                "recent_apps": recent_apps_map.get(d.id, []),
                "recent_domains": recent_domains_map.get(d.id, []),
                "revoked": d.revoked,
            }
            for d in devices
        ]
    }


@router.delete("/devices/{device_id}")
async def revoke_device(
    device_id: str,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Revoke a device, invalidate its tokens, and drop any active WebSocket immediately."""
    device = get_owned_device(db, device_id, user)
    device.revoked = True
    device.refresh_token_hash = ""
    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=device.child_id,
        who=user.display_name,
        action="device_revoked",
        ip=client_ip,
        old_val=device.id,
    )
    db.commit()
    await ws_manager.close_device(device.child_id, device.id, code=4403)
    log_flow(_logger, 1, "server", f"Revoked device {device.id}")
    return {"status": "revoked", "device_id": device.id}


@router.post("/heartbeat", response_model=HeartbeatResponse)
def heartbeat(
    body: HeartbeatRequest,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> HeartbeatResponse:
    """Receive 60s heartbeat, compute clock skew, and return latest policy_version."""
    if body.device_id != device.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Device ID mismatch")

    now = utc_now()
    device.last_seen_at = now
    device.policy_version = body.policy_version
    device.used_sec_today = body.used_sec_today
    device.state = body.state

    latest_ver = (
        db.query(func.max(PolicyRecord.version))
        .filter(PolicyRecord.child_id == device.child_id)
        .scalar()
        or 0
    )
    pending = (
        db.query(CommandRecord)
        .filter(
            CommandRecord.child_id == device.child_id,
            CommandRecord.delivered.is_(False),
        )
        .all()
    )
    commands = [CommandItem(id=c.id, cmd=c.cmd, minutes=c.minutes) for c in pending]
    for cmd in pending:
        cmd.delivered = True

    db.commit()
    skew_sec = round((now - ensure_utc(body.agent_ts)).total_seconds(), 2)
    log_flow(
        _logger,
        1,
        "server",
        f"Heartbeat from {device.id} state={body.state} local_v={body.policy_version} server_v={latest_ver}",
    )
    return HeartbeatResponse(
        policy_version=latest_ver,
        server_ts=now,
        clock_skew_sec=skew_sec,
        commands=commands,
    )

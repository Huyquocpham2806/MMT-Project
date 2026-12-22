"""L0 ping, L1 parent authentication, and child profile management routes."""

from __future__ import annotations

import json
import secrets
from datetime import timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from common.logging_cfg import get_logger, log_flow
from common.schemas import ChildCreateRequest, LoginRequest, RegisterRequest, build_default_policy
from server.config import Settings
from server.deps import (
    get_current_session_and_user,
    get_db,
    get_settings,
    record_audit,
    require_parent_read,
    require_parent_write,
)
from server.models import Child, Device, Parent, PolicyRecord, SessionRecord, utc_now
from server.security import (
    IpRateLimiter,
    create_jwt,
    dummy_verify_password,
    ensure_utc,
    get_owned_child,
    hash_password,
    verify_csrf,
    verify_password,
)

router = APIRouter()
_logger = get_logger("ogk.server.auth")
_auth_limiter = IpRateLimiter(max_requests=20, window_sec=60)


@router.get("/ping")
def ping() -> dict[str, str]:
    """L0 healthcheck proving Web <-> Server <-> Agent connectivity."""
    log_flow(_logger, 0, "server", "Ping OK")
    return {
        "status": "ok",
        "service": "ogk-server",
        "server_ts": utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Register a new parent account with Argon2id password hashing."""
    client_ip = request.client.host if request.client else "unknown"
    limiter = getattr(request.app.state, "auth_limiter", _auth_limiter)
    limiter.check(client_ip)

    normalized_email = body.email.strip().lower()
    existing = db.query(Parent).filter(Parent.email == normalized_email).first()
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Email already registered")

    display_name = body.display_name.strip() or normalized_email.split("@")[0]
    parent = Parent(
        id=f"par_{secrets.token_hex(6)}",
        email=normalized_email,
        password_hash=hash_password(body.password),
        display_name=display_name,
        role="parent",
    )
    db.add(parent)
    db.commit()
    log_flow(_logger, 1, "server", f"Parent registered: {parent.id}")
    return {"user_id": parent.id, "email": parent.email, "role": parent.role}


@router.post("/auth/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Authenticate parent, enforce 5-attempt lockout, and issue HttpOnly session cookie."""
    client_ip = request.client.host if request.client else "unknown"
    limiter = getattr(request.app.state, "auth_limiter", _auth_limiter)
    limiter.check(client_ip)

    normalized_email = body.email.strip().lower()
    user = db.query(Parent).filter(Parent.email == normalized_email).first()
    now = utc_now()

    if user is None:
        # Equalize Argon2id work to avoid leaking whether an email is registered.
        dummy_verify_password(body.password)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    if user.locked_until and ensure_utc(user.locked_until) > now:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account temporarily locked due to repeated failed attempts",
        )

    if not verify_password(body.password, user.password_hash):
        user.failed_attempts += 1
        if user.failed_attempts >= settings.login_max_failures:
            user.locked_until = now + timedelta(minutes=settings.login_lockout_min)
            user.failed_attempts = 0
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    user.failed_attempts = 0
    user.locked_until = None

    session_id = f"ses_{secrets.token_hex(12)}"
    csrf_token = secrets.token_urlsafe(24)
    ttl = timedelta(hours=settings.session_ttl_hours)

    db.add(
        SessionRecord(
            id=session_id,
            parent_id=user.id,
            csrf_token=csrf_token,
            expires_at=now + ttl,
        )
    )
    db.commit()

    jwt_token = create_jwt(
        subject=user.id,
        token_type="session",
        extra_claims={"sid": session_id, "role": user.role},
        settings=settings,
        ttl=ttl,
    )
    response.set_cookie(
        key="ogk_session",
        value=jwt_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=int(ttl.total_seconds()),
    )
    # Non-HttpOnly CSRF cookie lets same-origin dashboard pages echo X-CSRF-Token;
    # authoritative verification still checks SessionRecord.csrf_token on the server.
    response.set_cookie(
        key="csrf_token",
        value=csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=int(ttl.total_seconds()),
    )
    log_flow(_logger, 1, "server", f"Parent logged in: {user.id}")
    return {"user_id": user.id, "role": user.role, "csrf_token": csrf_token}


@router.post("/auth/logout")
def logout(
    response: Response,
    x_csrf_token: str | None = Header(default=None),
    auth: tuple[SessionRecord, Parent] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Revoke server-side session after verifying CSRF token (prevents logout CSRF)."""
    session_record, user = auth
    verify_csrf(x_csrf_token, session_record.csrf_token)
    session_record.revoked = True
    db.commit()
    response.delete_cookie("ogk_session")
    response.delete_cookie("csrf_token")
    log_flow(_logger, 1, "server", f"Parent logged out: {user.id}")
    return {"status": "logged_out"}


@router.get("/auth/me")
def me(
    auth: tuple[SessionRecord, Parent] = Depends(get_current_session_and_user),
) -> dict[str, str]:
    """Return authenticated parent profile and active CSRF token."""
    session_record, user = auth
    return {
        "user_id": user.id,
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role,
        "csrf_token": session_record.csrf_token,
    }


@router.post("/children", status_code=status.HTTP_201_CREATED)
def create_child(
    body: ChildCreateRequest,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Create a child profile seeded with safe default 6-11 policy v1."""
    child_id = f"ch_{secrets.token_hex(6)}"
    child = Child(
        id=child_id,
        parent_id=user.id,
        name=body.name.strip(),
        age_group=body.age_group,
    )
    db.add(child)
    db.flush()

    policy_id = f"pol_{secrets.token_hex(6)}"
    default_pol = build_default_policy(
        policy_id=policy_id,
        child_id=child_id,
        set_by=user.display_name,
        version=1,
    )
    db.add(
        PolicyRecord(
            id=policy_id,
            child_id=child_id,
            version=1,
            policy_json=json.dumps(default_pol, ensure_ascii=False),
            hmac="",
            set_by=user.display_name,
        )
    )
    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=child_id,
        who=user.display_name,
        action="child_created",
        ip=client_ip,
        new_val=child.name,
    )
    db.commit()
    log_flow(_logger, 1, "server", f"Created child {child_id} with default policy v1")
    return {
        "child_id": child.id,
        "name": child.name,
        "age_group": child.age_group,
        "created_at": ensure_utc(child.created_at).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


@router.get("/children")
def list_children(
    user: Parent = Depends(require_parent_read),
    db: Session = Depends(get_db),
) -> dict[str, list[dict]]:
    """List only children owned by the authenticated parent (anti-IDOR)."""
    query = db.query(Child)
    if user.role != "admin":
        query = query.filter(Child.parent_id == user.id)
    children = query.all()

    now = utc_now()
    online_cutoff = now - timedelta(seconds=150)
    results = []
    for child in children:
        latest_ver = (
            db.query(func.max(PolicyRecord.version))
            .filter(PolicyRecord.child_id == child.id)
            .scalar()
            or 0
        )
        devices = (
            db.query(Device)
            .filter(Device.child_id == child.id, Device.revoked.is_(False))
            .all()
        )
        online_count = sum(
            1
            for d in devices
            if d.last_seen_at is not None and ensure_utc(d.last_seen_at) >= online_cutoff
        )
        results.append(
            {
                "child_id": child.id,
                "name": child.name,
                "age_group": child.age_group,
                "policy_version": latest_ver,
                "online_devices": online_count,
            }
        )
    return {"children": results}


@router.post("/children/{child_id}/child-view-token", status_code=status.HTTP_201_CREATED)
def issue_child_view_token(
    child_id: str,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, str]:
    """Mint a scoped read-only JWT for /child-view/{child_id}/* (F-13 privilege isolation).

    Security rationale:
    Handing the child a dedicated `typ="child_view"` token allows them to inspect
    their own usage summary and audit log (`credentials: 'omit'`) without exposing
    the parent's cookie session or device credentials.
    """
    child = get_owned_child(db, child_id, user)
    ttl = timedelta(hours=settings.child_view_token_ttl_hours)
    expires_at = utc_now() + ttl
    token = create_jwt(
        subject=child.id,
        token_type="child_view",
        extra_claims={"role": "child_view", "parent_id": user.id},
        settings=settings,
        ttl=ttl,
    )
    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=child.id,
        who=user.display_name,
        action="child_view_token_issued",
        ip=client_ip,
        new_val=f"ttl={settings.child_view_token_ttl_hours}h",
    )
    db.commit()
    log_flow(_logger, 4, "server", f"Issued read-only child_view token for {child.id}")
    return {
        "child_id": child.id,
        "child_view_token": token,
        "expires_at": expires_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }

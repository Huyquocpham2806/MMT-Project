"""FastAPI dependency helpers for DB sessions, parent auth, CSRF, and device auth."""

from __future__ import annotations

from collections.abc import Generator

from fastapi import Cookie, Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from server.config import Settings
from server.models import Child, Device, Parent, SessionRecord, utc_now
from server.security import decode_jwt, ensure_utc, verify_csrf


def get_settings(request: Request) -> Settings:
    """Retrieve Settings stored on FastAPI app.state."""
    return request.app.state.settings


def get_db(request: Request) -> Generator[Session, None, None]:
    """Yield a SQLAlchemy Session per request and close it deterministically."""
    session_factory = request.app.state.session_factory
    db = session_factory()
    try:
        yield db
    finally:
        db.close()


def get_current_session_and_user(
    ogk_session: str | None = Cookie(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> tuple[SessionRecord, Parent]:
    """Authenticate parent via HttpOnly JWT cookie and verify non-revoked server session."""
    if not ogk_session:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    payload = decode_jwt(ogk_session, expected_type="session", settings=settings)
    session_id = payload.get("sid")
    parent_id = payload.get("sub")
    if not session_id or not parent_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid session")

    record = (
        db.query(SessionRecord)
        .filter(
            SessionRecord.id == session_id,
            SessionRecord.parent_id == parent_id,
            SessionRecord.revoked.is_(False),
        )
        .first()
    )
    if record is None or ensure_utc(record.expires_at) <= utc_now():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired or revoked",
        )

    user = db.query(Parent).filter(Parent.id == parent_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")
    return record, user


def require_parent_read(
    auth: tuple[SessionRecord, Parent] = Depends(get_current_session_and_user),
) -> Parent:
    """Require authenticated parent/admin role for parent read endpoints (RBAC)."""
    user = auth[1]
    # Explicitly block child_view or unknown roles from calling parent management endpoints.
    if user.role not in ("parent", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Parent or admin role required",
        )
    return user


def require_parent_write(
    x_csrf_token: str | None = Header(default=None),
    auth: tuple[SessionRecord, Parent] = Depends(get_current_session_and_user),
) -> Parent:
    """Require authenticated parent/admin role AND valid X-CSRF-Token on mutating endpoints."""
    session_record, user = auth
    if user.role not in ("parent", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Parent or admin role required",
        )
    verify_csrf(x_csrf_token, session_record.csrf_token)
    return user


def require_device(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Device:
    """Authenticate an enrolled Windows Agent via Bearer JWT access token."""
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing device Bearer token",
        )
    token = authorization[len("Bearer ") :].strip()
    payload = decode_jwt(token, expected_type="device_access", settings=settings)
    device_id = payload.get("sub")
    device = (
        db.query(Device)
        .filter(Device.id == device_id, Device.revoked.is_(False))
        .first()
    )
    if device is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device revoked or unknown",
        )
    return device


def require_child_view_access(
    child_id: str,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> str:
    """Authorize read-only /child-view/* strictly via Bearer token (F-13 isolation).

    Security rationale (F-13):
    Never accept the parent's `ogk_session` cookie on `/child-view/*`. Requiring an
    explicit read-only `child_view` JWT (or enrolled `device_access` JWT bound to
    the same `child_id`) ensures a browser handed to the child does not carry
    privileged parent session cookies.
    """
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Read-only child_view or device Bearer token required",
        )
    token = authorization[len("Bearer ") :].strip()
    try:
        payload = decode_jwt(token, expected_type="child_view", settings=settings)
    except HTTPException:
        device = require_device(authorization=authorization, db=db, settings=settings)
        if device.child_id != child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Child ID mismatch",
            ) from None
        return child_id

    if payload.get("sub") != child_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Child ID mismatch",
        )
    child_exists = db.query(Child.id).filter(Child.id == child_id).first()
    if child_exists is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Child profile not found",
        )
    return child_id


def record_audit(
    db: Session,
    child_id: str,
    who: str,
    action: str,
    ip: str = "",
    old_val: str = "",
    new_val: str = "",
) -> None:
    """Insert an immutable transparency audit log entry."""
    import secrets

    from server.models import AuditLog

    db.add(
        AuditLog(
            id=f"aud_{secrets.token_hex(8)}",
            child_id=child_id,
            who=who,
            action=action,
            ip=ip,
            old_val=old_val,
            new_val=new_val,
        )
    )

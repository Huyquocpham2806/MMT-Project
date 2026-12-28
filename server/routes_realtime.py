"""L4 events/reports/retention and L5 WebSocket urgent commands & child requests."""

from __future__ import annotations

import json
import secrets
import time
from collections import Counter
from datetime import timedelta

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from common.logging_cfg import get_logger, log_flow
from common.schemas import (
    ChildRequestCreate,
    EventBatchRequest,
    ParentCommandRequest,
    ParentRequestRespond,
    build_default_policy,
)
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
from server.models import (
    ChildRequest,
    CommandRecord,
    Device,
    EventRecord,
    Parent,
    PolicyRecord,
    utc_now,
)
from server.security import IpRateLimiter, decode_jwt, get_owned_child

router = APIRouter()
_logger = get_logger("ogk.server.realtime")
_request_limiter = IpRateLimiter(max_requests=20, window_sec=60)


class AgentConnectionManager:
    """Tracks live WebSocket connections keyed by child_id and device_id."""

    def __init__(self) -> None:
        self._connections: dict[str, dict[str, WebSocket]] = {}

    async def connect(self, child_id: str, device_id: str, ws: WebSocket) -> None:
        await ws.accept()
        self._connections.setdefault(child_id, {})[device_id] = ws

    def disconnect(self, child_id: str, device_id: str) -> None:
        child_map = self._connections.get(child_id)
        if child_map and device_id in child_map:
            del child_map[device_id]
            if not child_map:
                del self._connections[child_id]

    async def close_device(self, child_id: str, device_id: str, code: int = 4403) -> None:
        """Immediately terminate an active device WebSocket upon revocation."""
        child_map = self._connections.get(child_id)
        ws = child_map.get(device_id) if child_map else None
        self.disconnect(child_id, device_id)
        if ws is not None:
            try:
                await ws.close(code=code)
            except (WebSocketDisconnect, RuntimeError, OSError):
                pass

    async def push_to_child(self, child_id: str, payload: dict) -> int:
        """Push urgent command to all connected devices of a child; returns count sent."""
        child_map = dict(self._connections.get(child_id, {}))
        sent = 0
        for dev_id, ws in child_map.items():
            try:
                await ws.send_json(payload)
                sent += 1
            except (WebSocketDisconnect, RuntimeError, OSError):
                self.disconnect(child_id, dev_id)
        return sent


ws_manager = AgentConnectionManager()


def purge_expired_events(db: Session, retention_days: int) -> int:
    """Delete telemetry events older than `retention_days` (default 90 days)."""
    cutoff = utc_now() - timedelta(days=retention_days)
    deleted = db.query(EventRecord).filter(EventRecord.ts < cutoff).delete()
    db.commit()
    return int(deleted)


@router.post("/events")
def ingest_events(
    body: EventBatchRequest,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> dict[str, int]:
    """Ingest minimized 7-field events with strict idempotency_key deduplication."""
    purge_expired_events(db, settings.retention_days)
    accepted = 0
    duplicates = 0

    for ev in body.events:
        if ev.device_id != device.id or ev.child_id != device.child_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Event device_id/child_id does not match authenticated device",
            )
        exists = (
            db.query(EventRecord.id)
            .filter(EventRecord.idempotency_key == ev.idempotency_key)
            .first()
        )
        if exists is not None:
            duplicates += 1
            continue

        # Savepoint per event ensures an IntegrityError duplicate never rolls back
        # earlier valid events in the same batch.
        try:
            with db.begin_nested():
                db.add(
                    EventRecord(
                        idempotency_key=ev.idempotency_key,
                        ts=ev.ts,
                        device_id=ev.device_id,
                        child_id=ev.child_id,
                        type=ev.type.value,
                        subject=ev.subject,
                        duration_sec=ev.duration_sec,
                        policy_id=ev.policy_id,
                    )
                )
                db.flush()
            accepted += 1
        except IntegrityError:
            duplicates += 1

    db.commit()
    log_flow(
        _logger,
        4,
        "server",
        f"Ingested events from {device.id}: accepted={accepted}, duplicates={duplicates}",
    )
    return {"accepted": accepted, "duplicates": duplicates}


def _aggregate_reports(db: Session, child_id: str, days: int) -> dict:
    """Aggregate usage duration, top 10 apps/domains, and block counts."""
    now = utc_now()
    cutoff = now - timedelta(days=days)
    rows = (
        db.query(EventRecord)
        .filter(EventRecord.child_id == child_id, EventRecord.ts >= cutoff)
        .all()
    )

    total_sec = 0
    by_day: Counter[str] = Counter()
    app_sec: Counter[str] = Counter()
    domain_hits: Counter[str] = Counter()
    blocked_count = 0

    for r in rows:
        day_key = r.ts.strftime("%Y-%m-%d")
        if r.type in ("app_start", "app_stop"):
            total_sec += r.duration_sec
            by_day[day_key] += r.duration_sec
            app_sec[r.subject] += r.duration_sec
        elif r.type == "domain_query":
            domain_hits[r.subject] += 1
        elif r.type in ("blocked_app", "blocked_domain"):
            blocked_count += 1

    # Dong bo tong thoi luong hom nay voi bo dem thoi gian thuc (used_sec_today) tren thiet bi
    # dang hoat dong de tranh so lieu Bao cao/Bieu do thap hon trang Gia dinh.
    today_key = now.strftime("%Y-%m-%d")
    active_devices = (
        db.query(Device)
        .filter(
            Device.child_id == child_id,
            Device.revoked.is_(False),
            Device.used_sec_today > 0,
            Device.last_seen_at.is_not(None),
        )
        .all()
    )
    live_today_sec = sum(
        int(d.used_sec_today)
        for d in active_devices
        if d.last_seen_at is not None and d.last_seen_at.strftime("%Y-%m-%d") == today_key
    )
    if live_today_sec > by_day[today_key]:
        total_sec += live_today_sec - by_day[today_key]
        by_day[today_key] = live_today_sec

    return {
        "total_min": round(total_sec / 60, 1),
        "by_day": [{"date": k, "minutes": round(v / 60, 1)} for k, v in sorted(by_day.items())],
        "top_apps": [
            {"subject": name, "minutes": round(sec / 60, 1)}
            for name, sec in app_sec.most_common(10)
        ],
        "top_domains": [{"subject": dom, "count": cnt} for dom, cnt in domain_hits.most_common(10)],
        "blocked_count": blocked_count,
    }


@router.get("/children/{child_id}/reports")
def get_reports_parent(
    child_id: str,
    range_param: str = Query(default="day", alias="range", pattern="^(day|week)$"),
    user: Parent = Depends(require_parent_read),
    db: Session = Depends(get_db),
) -> dict:
    """Return day/week usage summary for parent dashboard (anti-IDOR)."""
    child = get_owned_child(db, child_id, user)
    days = 1 if range_param == "day" else 7
    return _aggregate_reports(db, child.id, days)


@router.get("/child-view/{child_id}/today")
def get_today_child_view(
    child_id: str = Depends(require_child_view_access),
    db: Session = Depends(get_db),
) -> dict:
    """Return identical daily summary to read-only child_view or enrolled device (F-13)."""
    return _aggregate_reports(db, child_id, days=1)


@router.delete("/children/{child_id}/data")
async def delete_child_data(
    child_id: str,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
) -> dict[str, str | int]:
    """Delete all stored events/requests for a child and push `purge` command to agent."""
    child = get_owned_child(db, child_id, user)
    deleted_events = db.query(EventRecord).filter(EventRecord.child_id == child.id).delete()
    db.query(ChildRequest).filter(ChildRequest.child_id == child.id).delete()

    cmd_id = f"cmd_{secrets.token_hex(6)}"
    cmd_row = CommandRecord(id=cmd_id, child_id=child.id, cmd="purge")
    db.add(cmd_row)

    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=child.id,
        who=user.display_name,
        action="child_data_purged",
        ip=client_ip,
        old_val=f"{deleted_events} events",
    )
    db.commit()

    sent = await ws_manager.push_to_child(child.id, {"id": cmd_id, "cmd": "purge"})
    if sent > 0:
        cmd_row.delivered = True
        db.commit()
    log_flow(_logger, 4, "server", f"Purged {deleted_events} events for child {child.id}")
    return {"status": "purged", "deleted_events": int(deleted_events), "ws_pushed": sent}


@router.post("/children/{child_id}/commands")
async def send_urgent_command(
    child_id: str,
    body: ParentCommandRequest,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
) -> dict[str, str | int | float | bool | None]:
    """Send urgent lock/unlock/add_time command over WebSocket (< 5s target)."""
    started = time.monotonic()
    child = get_owned_child(db, child_id, user)
    minutes = body.minutes if body.cmd == "add_time" else None
    if body.cmd == "add_time" and minutes is None:
        minutes = 15

    cmd_id = f"cmd_{secrets.token_hex(6)}"
    cmd_row = CommandRecord(id=cmd_id, child_id=child.id, cmd=body.cmd, minutes=minutes)
    db.add(cmd_row)

    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=child.id,
        who=user.display_name,
        action=f"urgent_command_{body.cmd}",
        ip=client_ip,
        new_val=f"minutes={minutes}" if minutes else body.cmd,
    )
    db.commit()

    payload: dict[str, str | int] = {"id": cmd_id, "cmd": body.cmd}
    if minutes is not None:
        payload["minutes"] = minutes
    sent = await ws_manager.push_to_child(child.id, payload)
    if sent > 0:
        cmd_row.delivered = True
        db.commit()

    elapsed = round(time.monotonic() - started, 3)
    log_flow(
        _logger,
        5,
        "server",
        f"Pushed urgent command {body.cmd.upper()} to {child.id} (ws={sent}) in {elapsed}s",
    )
    return {"command_id": cmd_id, "cmd": body.cmd, "ws_pushed": sent > 0, "elapsed_sec": elapsed}


@router.post("/requests", status_code=status.HTTP_201_CREATED)
def submit_child_request(
    body: ChildRequestCreate,
    request: Request,
    device: Device = Depends(require_device),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Allow the child (via Tray UI -> Service -> sync.py) to request more time or unblock."""
    limiter = getattr(request.app.state, "request_limiter", _request_limiter)
    limiter.check(device.id)
    req_id = f"req_{secrets.token_hex(6)}"
    db.add(
        ChildRequest(
            id=req_id,
            child_id=device.child_id,
            device_id=device.id,
            kind=body.kind,
            subject=body.subject.strip(),
            note=body.note.strip(),
        )
    )
    db.commit()
    log_flow(_logger, 5, "server", f"Child request {req_id} ({body.kind}) from {device.id}")
    return {"request_id": req_id, "status": "pending"}


@router.get("/children/{child_id}/requests")
def list_child_requests(
    child_id: str,
    user: Parent = Depends(require_parent_read),
    db: Session = Depends(get_db),
) -> dict[str, list[dict]]:
    """List pending and historical child requests for parent review."""
    child = get_owned_child(db, child_id, user)
    rows = (
        db.query(ChildRequest)
        .filter(ChildRequest.child_id == child.id)
        .order_by(ChildRequest.created_at.desc())
        .all()
    )
    return {
        "requests": [
            {
                "id": r.id,
                "child_id": r.child_id,
                "device_id": r.device_id,
                "kind": r.kind,
                "subject": r.subject,
                "note": r.note,
                "status": r.status,
                "reply": r.reply,
                "created_at": r.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
            for r in rows
        ]
    }


@router.post("/requests/{request_id}/respond")
async def respond_to_request(
    request_id: str,
    body: ParentRequestRespond,
    request: Request,
    user: Parent = Depends(require_parent_write),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    """Approve or reject a child's request; if approved 'more_time', push add_time via WS."""
    row = db.query(ChildRequest).filter(ChildRequest.id == request_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Request not found")
    get_owned_child(db, row.child_id, user)
    if row.status != "pending":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Request has already been processed",
        )

    row.status = body.decision
    row.reply = body.reply.strip()

    ws_payload = None
    cmd_row = None
    unblocked_version: int | None = None
    if body.decision == "approved" and row.kind == "more_time":
        cmd_id = f"cmd_{secrets.token_hex(6)}"
        if body.minutes == 0:
            # Chi mo khoa (giu nguyen phan gio con lai cua tre, khong cong them phut).
            cmd_row = CommandRecord(
                id=cmd_id,
                child_id=row.child_id,
                cmd="unlock",
                minutes=None,
            )
            db.add(cmd_row)
            ws_payload = {"id": cmd_id, "cmd": "unlock"}
        else:
            minutes = 15 if body.minutes is None else body.minutes
            cmd_row = CommandRecord(
                id=cmd_id,
                child_id=row.child_id,
                cmd="add_time",
                minutes=minutes,
            )
            db.add(cmd_row)
            ws_payload = {"id": cmd_id, "cmd": "add_time", "minutes": minutes}
    elif body.decision == "approved" and row.kind == "unblock":
        # Tu dong cap nhat Policy (tang policy_version + ky HMAC khi Agent tai) de mo chan that.
        current = (
            db.query(PolicyRecord)
            .filter(PolicyRecord.child_id == row.child_id)
            .order_by(PolicyRecord.version.desc())
            .first()
        )
        next_version = (current.version if current else 0) + 1
        if current is not None:
            policy_dict = json.loads(current.policy_json)
            base_policy_id = str(policy_dict.get("policy_id") or current.id).split(":v")[0]
        else:
            base_policy_id = f"pol_{secrets.token_hex(6)}"
            policy_dict = build_default_policy(
                policy_id=base_policy_id, child_id=row.child_id, set_by=user.display_name
            )

        subj = row.subject.strip().lower().rstrip(".")
        if subj.endswith(".exe"):
            app_rules = policy_dict.setdefault("app_rules", {"mode": "blocklist", "items": []})
            items = list(app_rules.get("items") or [])
            if app_rules.get("mode", "blocklist") == "blocklist":
                app_rules["items"] = [
                    it for it in items if str(it.get("name", "")).strip().lower() != subj
                ]
            elif not any(str(it.get("name", "")).strip().lower() == subj for it in items):
                items.append({"name": subj, "sha256": "", "reason": "Phụ huynh đã duyệt mở chặn"})
                app_rules["items"] = items
        elif subj:
            dom_rules = policy_dict.setdefault(
                "domain_rules", {"blocked": [], "allowed": [], "blocked_categories": []}
            )
            blocked_list = [
                str(d).strip().lower().rstrip(".") for d in (dom_rules.get("blocked") or [])
            ]
            allowed_list = [
                str(d).strip().lower().rstrip(".") for d in (dom_rules.get("allowed") or [])
            ]
            new_blocked = [d for d in blocked_list if d != subj and not d.endswith(f".{subj}")]
            was_explicitly_blocked = len(new_blocked) < len(blocked_list)
            dom_rules["blocked"] = new_blocked
            # Chi them vao allowed neu mien bi chan boi nhom danh muc (khong nam trong blocked),
            # tranh de sot trong allowed gay vo hieu hoa khi phu huynh chan lai lan sau.
            if not was_explicitly_blocked and subj not in allowed_list:
                allowed_list.append(subj)
            dom_rules["allowed"] = allowed_list

        policy_dict["policy_id"] = base_policy_id
        policy_dict["policy_version"] = next_version
        policy_dict["child_id"] = row.child_id
        policy_dict["set_by"] = user.display_name
        policy_dict["set_at"] = utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")

        db.add(
            PolicyRecord(
                id=f"{base_policy_id}:v{next_version}",
                child_id=row.child_id,
                version=next_version,
                policy_json=json.dumps(policy_dict, ensure_ascii=False),
                hmac="",
                set_by=user.display_name,
            )
        )
        unblocked_version = next_version
        ws_payload = {"id": f"sync_{next_version}_{secrets.token_hex(4)}", "cmd": "sync_policy"}

    client_ip = request.client.host if request.client else ""
    record_audit(
        db,
        child_id=row.child_id,
        who=user.display_name,
        action=f"request_{body.decision}",
        ip=client_ip,
        old_val=f"v{unblocked_version - 1}" if unblocked_version else "",
        new_val=(
            f"unblocked {row.subject} -> policy v{unblocked_version} ({row.reply})"
            if unblocked_version
            else f"{row.kind}:{row.subject} ({row.reply})"
        ),
    )
    db.commit()

    if ws_payload:
        sent = await ws_manager.push_to_child(row.child_id, ws_payload)
        if sent > 0 and cmd_row is not None:
            cmd_row.delivered = True
            db.commit()

    log_flow(_logger, 5, "server", f"Request {row.id} {body.decision} by {user.id}")
    return {"request_id": row.id, "status": row.status}


@router.websocket("/ws/agent")
async def agent_websocket(websocket: WebSocket) -> None:
    """Persistent WebSocket channel authenticated strictly via Authorization Bearer header (F-12).

    Security rationale (F-12):
    Rejecting `?token=` query parameters prevents device JWTs from leaking into
    HTTP server access logs, proxy logs, or monitoring traces.
    """
    if "token" in websocket.query_params:
        await websocket.close(code=4401)
        return
    authorization = websocket.headers.get("authorization") or ""
    if not authorization.startswith("Bearer "):
        await websocket.close(code=4401)
        return
    token = authorization[len("Bearer ") :].strip()
    if not token:
        await websocket.close(code=4401)
        return

    settings: Settings = websocket.app.state.settings
    session_factory = websocket.app.state.session_factory
    db: Session = session_factory()
    try:
        try:
            payload = decode_jwt(token, expected_type="device_access", settings=settings)
        except HTTPException:
            await websocket.close(code=4401)
            return

        device_id = payload.get("sub")
        device = db.query(Device).filter(Device.id == device_id, Device.revoked.is_(False)).first()
        if device is None:
            await websocket.close(code=4403)
            return
        child_id = device.child_id
    finally:
        db.close()

    await ws_manager.connect(child_id, device_id, websocket)
    log_flow(_logger, 5, "server", f"WebSocket connected: {device_id}")
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(child_id, device_id)
        log_flow(_logger, 5, "server", f"WebSocket disconnected: {device_id}")

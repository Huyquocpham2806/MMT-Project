"""Bo dem thoi gian su dung (Timekeeper) cho OGK-Agent tren Windows.

Module nay thuoc phan viec cua Duong (Khoi A - Luong L2, L3, L5, M6).
Nhiem vu chinh:
1. Dem thoi gian su dung thuc bang dong ho don dieu ``time.monotonic()``
   (khong cong gio khi man hinh khoa hoac tre khong thao tac > 5 phut).
2. Kiem tra han muc theo ngay (ngay thuong / cuoi tuan) va ma tran lich tuan 7x48.
3. Phat canh bao truoc 10 / 5 / 1 phut va cho 60 giay an han truoc khi khoa.
4. Chong chinh lui dong ho Windows bang cach neo thoi gian tin cay voi ``monotonic``
   va doi chieu ``server_ts`` tu nhip tim (heartbeat).
5. Xu ly lenh khan (lock / unlock / add_time) va che do ngoai tuyen (fail_open_limited).
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

LOGGER = logging.getLogger(__name__)

AgentState = Literal["active", "idle", "grace", "locked"]

# Tap su kien hop le theo AGENTS.md (rang buoc #4) va docs/CONTRACT.md.
VALID_EVENT_TYPES = frozenset(
    {
        "app_start",
        "app_stop",
        "domain_query",
        "blocked_app",
        "blocked_domain",
        "quota_warning",
        "locked",
        "unlock_request",
        "override_granted",
    }
)


def default_schedule_6_11() -> list[list[int]]:
    """Lich tuan mac dinh cho tre 6-11 tuoi: cho phep 07:00-21:00 (o 14..41)."""
    day_row = [1 if 14 <= slot < 42 else 0 for slot in range(48)]
    return [list(day_row) for _ in range(7)]


def _format_utc_iso(dt_utc: datetime) -> str:
    """Chuan hoa thoi gian ve chuoi UTC ISO-8601 (vi du 2026-11-21T08:00:00Z)."""
    return dt_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc_iso(value: str | datetime) -> datetime:
    """Chuyen chuoi ISO-8601 hoac datetime ve datetime mui gio UTC."""
    if isinstance(value, datetime):
        return value.astimezone(UTC) if value.tzinfo else value.replace(tzinfo=UTC)
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)


DEFAULT_POLICY_TIMEZONE = "Asia/Ho_Chi_Minh"
DEFAULT_UNLOCK_MINUTES = 30
DEFAULT_OFFLINE_FORWARD_JUMP_SEC = 16 * 3600.0


def _resolve_policy_tz(tz_name: str) -> tzinfo:
    """Chuyen ten mui gio IANA thanh tzinfo, doc lap voi mui gio OS (chong doi Timezone).

    Co du phong UTC+7 cho ``Asia/Ho_Chi_Minh`` khi Windows khong cai goi ``tzdata``.
    """
    cleaned = tz_name.strip() or DEFAULT_POLICY_TIMEZONE
    if cleaned.upper() in ("UTC", "ETC/UTC", "Z"):
        return UTC
    try:
        return ZoneInfo(cleaned)
    except ZoneInfoNotFoundError:
        if cleaned in ("Asia/Ho_Chi_Minh", "Asia/Saigon"):
            return timezone(timedelta(hours=7))
        LOGGER.warning(
            "[L2][agent ] Unknown timezone %r without tzdata; falling back to UTC+7",
            cleaned,
        )
        return timezone(timedelta(hours=7))


@dataclass(frozen=True)
class TimePolicy:
    """Ban sao gon gang cua cac truong thoi gian trong Policy JSON (CONTRACT.md)."""

    policy_id: str = "pol_default"
    policy_version: int = 0
    child_id: str = "ch_unknown"
    set_by: str = "Phụ huynh"
    weekday_quota_min: int = 90
    weekend_quota_min: int = 120
    schedule: list[list[int]] = field(default_factory=default_schedule_6_11)
    warnings_min: tuple[int, ...] = (10, 5, 1)
    grace_sec: int = 60
    offline_mode: Literal["fail_open_limited", "fail_closed"] = "fail_open_limited"
    offline_after_days: int = 3
    timezone: str = DEFAULT_POLICY_TIMEZONE

    @classmethod
    def from_policy_dict(cls, raw: dict[str, Any]) -> TimePolicy:
        """Doc va kiem tra du lieu Policy JSON nhan tu Server / Local Cache."""
        quota = raw.get("daily_quota_min") or {}
        weekday_min = int(quota.get("weekday", 90))
        weekend_min = int(quota.get("weekend", 120))
        if weekday_min < 1 or weekend_min < 1:
            raise ValueError("daily_quota_min phai >= 1 phut")

        schedule_raw = raw.get("schedule") or default_schedule_6_11()
        if len(schedule_raw) != 7 or any(
            len(row) != 48 or any(cell not in (0, 1) for cell in row) for row in schedule_raw
        ):
            raise ValueError("schedule phai la ma tran 7x48 chi gom 0 va 1")
        schedule = [[int(cell) for cell in row] for row in schedule_raw]

        warnings_raw = raw.get("warnings_min", [10, 5, 1])
        warnings = tuple(sorted({int(w) for w in warnings_raw if int(w) > 0}, reverse=True))

        grace_sec = int(raw.get("grace_sec", 60))
        if grace_sec < 0:
            raise ValueError("grace_sec khong duoc am")

        offline_raw = raw.get("offline") or {}
        offline_mode_raw = str(offline_raw.get("mode", "fail_open_limited"))
        if offline_mode_raw not in ("fail_open_limited", "fail_closed"):
            raise ValueError(f"offline.mode khong hop le: {offline_mode_raw}")
        offline_after_days = max(1, int(offline_raw.get("after_days", 3)))

        set_by = str(raw.get("set_by") or "Phụ huynh").strip() or "Phụ huynh"
        tz_name = str(raw.get("timezone") or DEFAULT_POLICY_TIMEZONE).strip() or (
            DEFAULT_POLICY_TIMEZONE
        )

        return cls(
            policy_id=str(raw.get("policy_id", "pol_default")),
            policy_version=int(raw.get("policy_version", 0)),
            child_id=str(raw.get("child_id", "ch_unknown")),
            set_by=set_by,
            weekday_quota_min=weekday_min,
            weekend_quota_min=weekend_min,
            schedule=schedule,
            warnings_min=warnings,
            grace_sec=grace_sec,
            offline_mode=offline_mode_raw,  # type: ignore[arg-type]
            offline_after_days=offline_after_days,
            timezone=tz_name,
        )


@dataclass(frozen=True)
class TickResult:
    """Ket qua moi nhip cap nhat cua Timekeeper tra ve cho Windows Service."""

    state: AgentState
    remaining_sec: float
    used_sec_today: float
    should_lock_now: bool
    clock_tamper_detected: bool
    last_block: dict[str, str] | None
    events: list[dict[str, Any]]


class Timekeeper:
    """Quan ly thoi gian su dung, lich tuan 7x48, an han va chong chinh gio.

    Thiet ke cho phep truyen ``monotonic_fn`` va ``wall_clock_fn`` tu ben ngoai
    de unit test mo phong hang gio su dung chi trong vai mili-giay.
    """

    def __init__(
        self,
        device_id: str,
        policy: TimePolicy | dict[str, Any] | None = None,
        *,
        idle_threshold_sec: float = 300.0,
        clock_tamper_threshold_sec: float = 60.0,
        offline_forward_jump_threshold_sec: float = DEFAULT_OFFLINE_FORWARD_JUMP_SEC,
        default_unlock_minutes: int = DEFAULT_UNLOCK_MINUTES,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], datetime] | None = None,
        local_tz: tzinfo | None = None,
    ) -> None:
        self.device_id = device_id
        self.idle_threshold_sec = idle_threshold_sec
        self.clock_tamper_threshold_sec = clock_tamper_threshold_sec
        self.offline_forward_jump_threshold_sec = offline_forward_jump_threshold_sec
        self.default_unlock_minutes = max(1, int(default_unlock_minutes))
        self._monotonic_fn = monotonic_fn
        self._wall_clock_fn: Callable[[], datetime] = (
            wall_clock_fn if wall_clock_fn is not None else lambda: datetime.now(UTC)
        )

        if policy is None:
            self.policy = TimePolicy()
        elif isinstance(policy, TimePolicy):
            self.policy = policy
        else:
            self.policy = TimePolicy.from_policy_dict(policy)

        # Ly do bao mat: Khong tin mui gio OS cuc bo (tre co the doi Windows timezone +12h
        # de dich chuyen lich 7x48). Mac dinh dung mui gio ghim trong Policy da ky HMAC.
        self._explicit_local_tz = local_tz
        self._local_tz: tzinfo = (
            local_tz if local_tz is not None else _resolve_policy_tz(self.policy.timezone)
        )

        # Neo dong ho tin cay (Trusted Clock):
        # Moi tinh toan thoi luong va lich tuan dua tren (anchor_utc + delta_monotonic)
        # de viec tre chinh lui dong ho Windows khong the lam tang quota hoac ne lich.
        now_mono = self._monotonic_fn()
        now_wall = self._wall_clock_fn().astimezone(UTC)

        self._anchor_mono: float = now_mono
        self._anchor_utc: datetime = now_wall
        self._last_mono: float = now_mono
        self._last_wall: datetime = now_wall
        self._last_server_sync_utc: datetime = now_wall

        self._current_local_date = self._trusted_local_now(now_mono).date()
        self._used_sec_today: float = 0.0
        self._bonus_sec_today: float = 0.0
        self._warned_thresholds: set[int] = set()

        self._state: AgentState = "active"
        self._grace_deadline_mono: float | None = None
        self._manual_lock: bool = False
        self._unlock_override_until_mono: float | None = None
        self._lock_event_emitted: bool = False
        self._clock_tamper_detected: bool = False
        self._last_tamper_event_mono: float | None = None
        self._last_block: dict[str, str] | None = None

    # ------------------------------------------------------------------
    # Ham tien ich noi bo ve thoi gian va su kien
    # ------------------------------------------------------------------

    def _trusted_utc_now(self, now_mono: float) -> datetime:
        """Tinh gio UTC tin cay tu diem neo + do lech monotonic (khong bi chinh gio)."""
        elapsed = max(0.0, now_mono - self._anchor_mono)
        return self._anchor_utc + timedelta(seconds=elapsed)

    def _trusted_local_now(self, now_mono: float) -> datetime:
        """Quy doi gio UTC tin cay sang mui gio dia phuong de tra ma tran 7x48."""
        return self._trusted_utc_now(now_mono).astimezone(self._local_tz)

    def _make_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int,
        now_mono: float,
    ) -> dict[str, Any]:
        """Tao ban ghi su kien dung 7 truong theo AGENTS.md va CONTRACT.md."""
        if event_type not in VALID_EVENT_TYPES:
            raise ValueError(f"Loai su kien khong hop le: {event_type}")
        return {
            "ts": _format_utc_iso(self._trusted_utc_now(now_mono)),
            "device_id": self.device_id,
            "child_id": self.policy.child_id,
            "type": event_type,
            "subject": subject,
            "duration_sec": max(0, int(duration_sec)),
            "policy_id": self.policy.policy_id,
        }

    def _make_block_info(self, reason: str, set_by: str | None = None) -> dict[str, str]:
        """Tao thong diep giai thich ly do khoa/chan (Nguyen tac NT4)."""
        return {
            "subject": "screen_time",
            "reason": reason,
            "set_by": (set_by or self.policy.set_by).strip() or "Phụ huynh",
        }

    def _daily_budget_sec(self, local_dt: datetime) -> float:
        """Han muc giay trong ngay (ngay thuong: T2-T6, cuoi tuan: T7-CN) + gio thuong."""
        is_weekend = local_dt.weekday() >= 5
        base_min = self.policy.weekend_quota_min if is_weekend else self.policy.weekday_quota_min
        return base_min * 60.0 + self._bonus_sec_today

    def _is_schedule_allowed(self, local_dt: datetime) -> bool:
        """Tra ma tran lich tuan 7x48 (moi o 30 phut: 1 = cho phep, 0 = khoa)."""
        day_idx = local_dt.weekday()  # 0 = Thu 2 ... 6 = Chu Nhat
        slot_idx = local_dt.hour * 2 + (local_dt.minute // 30)
        return self.policy.schedule[day_idx][slot_idx] == 1

    def _next_schedule_lock_utc(self, local_dt: datetime) -> datetime | None:
        """Tim moc thoi gian khoa ke tiep theo lich 7x48 (trong vong 7 ngay toi)."""
        if not self._is_schedule_allowed(local_dt):
            return local_dt.astimezone(UTC)

        # Bat dau tu o 30 phut tiep theo.
        slot_start_minute = 30 if local_dt.minute >= 30 else 0
        current_slot_start = local_dt.replace(minute=slot_start_minute, second=0, microsecond=0)
        for step in range(1, 7 * 48 + 1):
            candidate = current_slot_start + timedelta(minutes=30 * step)
            if not self._is_schedule_allowed(candidate):
                return candidate.astimezone(UTC)
        return None

    def _is_offline_expired(self, now_mono: float) -> bool:
        """Kiem tra thiet bi da mat ket noi server qua so ngay cau hinh chua (ben qua reboot)."""
        offline_sec = max(
            0.0, (self._trusted_utc_now(now_mono) - self._last_server_sync_utc).total_seconds()
        )
        return offline_sec >= self.policy.offline_after_days * 86400.0

    def _has_active_unlock_override(self, now_mono: float) -> bool:
        """Lenh unlock chi co hieu luc co thoi han (khong bo qua luat suot ca ngay)."""
        return (
            self._unlock_override_until_mono is not None
            and now_mono < self._unlock_override_until_mono
        )

    def _rollover_day_if_needed(self, local_dt: datetime) -> None:
        """Sang ngay moi theo gio tin cay thi dat lai bo dem hom nay."""
        if local_dt.date() != self._current_local_date:
            LOGGER.info(
                "[L3][agent ] New day %s detected; resetting daily screen-time counter",
                local_dt.date().isoformat(),
            )
            self._current_local_date = local_dt.date()
            self._used_sec_today = 0.0
            self._bonus_sec_today = 0.0
            self._warned_thresholds.clear()
            self._grace_deadline_mono = None
            self._lock_event_emitted = False
            self._unlock_override_until_mono = None
            if not self._manual_lock:
                self._last_block = None

    def _check_clock_tampering(
        self,
        now_mono: float,
        now_wall: datetime,
    ) -> dict[str, Any] | None:
        """Phat hien tre chinh dong ho Windows (lui hoac tua gio dot ngot).

        So sanh buoc nhay cua dong ho he thong (wall_clock) voi dong ho don dieu
        (monotonic). Neu chenh lech vuot nguong (mac dinh 60s), ghi nhan su kien
        canh bao nhung KHONG thay doi diem neo tin cay va KHONG tang quota.
        """
        delta_mono = max(0.0, now_mono - self._last_mono)
        delta_wall = (now_wall - self._last_wall).total_seconds()
        jump_sec = delta_wall - delta_mono

        # Kiem tra ca buoc nhay dot ngot lan do lech tich luy (chong chinh lui nho nhieu lan).
        trusted_utc = self._trusted_utc_now(now_mono)
        cumulative_drift_sec = (now_wall - trusted_utc).total_seconds()

        if abs(jump_sec) > self.clock_tamper_threshold_sec:
            self._clock_tamper_detected = True
            self._last_tamper_event_mono = now_mono
            direction = "backward" if jump_sec < 0 else "forward"
            LOGGER.warning(
                "[L3][agent ] Clock tampering detected (%s %.1fs); ignoring OS clock jump",
                direction,
                abs(jump_sec),
            )
            return self._make_event(
                event_type="quota_warning",
                subject="clock_tamper",
                duration_sec=round(abs(jump_sec)),
                now_mono=now_mono,
            )

        if abs(cumulative_drift_sec) > self.clock_tamper_threshold_sec and (
            self._last_tamper_event_mono is None
            or (now_mono - self._last_tamper_event_mono) >= 60.0
        ):
            self._clock_tamper_detected = True
            self._last_tamper_event_mono = now_mono
            direction = "backward" if cumulative_drift_sec < 0 else "forward"
            LOGGER.warning(
                "[L3][agent ] Cumulative OS clock drift detected (%s %.1fs); keeping trusted clock",
                direction,
                abs(cumulative_drift_sec),
            )
            return self._make_event(
                event_type="quota_warning",
                subject="clock_tamper",
                duration_sec=round(abs(cumulative_drift_sec)),
                now_mono=now_mono,
            )
        return None

    def export_state(self) -> dict[str, Any]:
        """Xuat trang thai dem gio, moc UTC cao nhat va moc dong bo server de luu xuong SQLite.

        Ly do bao mat: Ngan chan viec tre khoi dong lai may tinh, lui/tua tien dong ho BIOS
        khi mat mang de reset ``used_sec_today`` ve 0 hoac reset bo dem offline 3 ngay.
        """
        now_mono = self._monotonic_fn()
        trusted_utc = self._trusted_utc_now(now_mono)
        return {
            "local_date": self._current_local_date.isoformat(),
            "used_sec_today": round(self._used_sec_today, 3),
            "bonus_sec_today": round(self._bonus_sec_today, 3),
            "last_trusted_utc": _format_utc_iso(trusted_utc),
            "last_server_sync_utc": _format_utc_iso(self._last_server_sync_utc),
            "manual_lock": bool(self._manual_lock),
            "manual_lock_set_by": (
                self._last_block.get("set_by", self.policy.set_by)
                if self._manual_lock and isinstance(self._last_block, dict)
                else ""
            ),
        }

    def restore_state(self, saved: dict[str, Any]) -> dict[str, Any] | None:
        """Khoi phuc trang thai sau khi khoi dong lai Service va chong lui/tua tien dong ho BIOS.

        Ly do bao mat:
        - Neu dong ho hien tai lui sau ``last_trusted_utc`` qua nguong -> giu moc cao nhat.
        - Neu dong ho hien tai tua TIEN qua ngay moi khi chua co ``server_ts`` xac thuc
          (du chi tua +3h/+5h qua 00:00) hoac vuot ``offline_forward_jump_threshold_sec``
          -> giu nguyen ngay & ``used_sec_today`` cu cho den khi ``server_ts`` xac nhan
          ngay moi that su (chong tat mang + tua dong ho qua nua dem de reset quota).
        - Khoi phuc ``manual_lock`` de reboot khong the go lenh Khoa ngay cua phu huynh.
        - Khoi phuc ``last_server_sync_utc`` de reboot khong reset bo dem offline 3 ngay.
        """
        if not isinstance(saved, dict):
            return None
        now_mono = self._monotonic_fn()
        tamper_event: dict[str, Any] | None = None

        saved_sync_raw = saved.get("last_server_sync_utc")
        if isinstance(saved_sync_raw, str) and saved_sync_raw.strip():
            self._last_server_sync_utc = _parse_utc_iso(saved_sync_raw)

        saved_date = str(saved.get("local_date") or "").strip()
        saved_used = max(0.0, float(saved.get("used_sec_today", 0.0)))
        saved_utc: datetime | None = None
        saved_utc_raw = saved.get("last_trusted_utc")
        if isinstance(saved_utc_raw, str) and saved_utc_raw.strip():
            saved_utc = _parse_utc_iso(saved_utc_raw)
            current_anchor = self._trusted_utc_now(now_mono)
            rollback_sec = (saved_utc - current_anchor).total_seconds()
            forward_jump_sec = (current_anchor - saved_utc).total_seconds()
            crossed_day_unverified = (
                bool(saved_date)
                and saved_used > 0.0
                and current_anchor.astimezone(self._local_tz).date().isoformat() > saved_date
            )
            if rollback_sec > self.clock_tamper_threshold_sec:
                self._anchor_utc = saved_utc
                self._anchor_mono = now_mono
                self._clock_tamper_detected = True
                self._last_tamper_event_mono = now_mono
                LOGGER.warning(
                    "[L3][agent ] Offline/reboot clock rollback detected (%.1fs); clamped to high-water mark",
                    rollback_sec,
                )
                tamper_event = self._make_event(
                    event_type="quota_warning",
                    subject="clock_tamper",
                    duration_sec=round(rollback_sec),
                    now_mono=now_mono,
                )
            elif forward_jump_sec >= self.offline_forward_jump_threshold_sec or (
                crossed_day_unverified and forward_jump_sec > self.clock_tamper_threshold_sec
            ):
                self._anchor_utc = saved_utc
                self._anchor_mono = now_mono
                if forward_jump_sec >= self.offline_forward_jump_threshold_sec:
                    self._clock_tamper_detected = True
                    self._last_tamper_event_mono = now_mono
                    LOGGER.warning(
                        "[L3][agent ] Suspicious offline forward clock jump (%.1fs); holding previous date until server_ts sync",
                        forward_jump_sec,
                    )
                    tamper_event = self._make_event(
                        event_type="quota_warning",
                        subject="clock_tamper",
                        duration_sec=round(forward_jump_sec),
                        now_mono=now_mono,
                    )
                else:
                    LOGGER.info(
                        "[L3][agent ] Unverified offline date rollover (+%.1fs); holding quota until server_ts confirms new day",
                        forward_jump_sec,
                    )

        local_now = self._trusted_local_now(now_mono)
        self._current_local_date = local_now.date()

        if saved_date == self._current_local_date.isoformat():
            self._used_sec_today = saved_used
            self._bonus_sec_today = max(0.0, float(saved.get("bonus_sec_today", 0.0)))
            rem = self.remaining_sec(now_mono)
            self._warned_thresholds = {w for w in self.policy.warnings_min if rem <= w * 60.0}
            LOGGER.info(
                "[L3][agent ] Restored daily screen-time state for %s (used=%ds, bonus=%ds)",
                saved_date,
                round(self._used_sec_today),
                round(self._bonus_sec_today),
            )

        if bool(saved.get("manual_lock", False)):
            actor = (
                str(saved.get("manual_lock_set_by") or self.policy.set_by).strip() or "Phụ huynh"
            )
            self._manual_lock = True
            self._state = "locked"
            self._last_block = self._make_block_info(
                "Phụ huynh yêu cầu khóa máy ngay", set_by=actor
            )
            self._lock_event_emitted = True
            LOGGER.info("[L3][agent ] Restored active manual parent lock across reboot")

        return tamper_event

    # ------------------------------------------------------------------
    # API cong khai de Service / Sync / IPC goi
    # ------------------------------------------------------------------

    def update_policy(self, policy: TimePolicy | dict[str, Any]) -> None:
        """Nap nong chinh sach moi (sau khi sync.py da verify HMAC) khong can restart."""
        new_policy = (
            policy if isinstance(policy, TimePolicy) else TimePolicy.from_policy_dict(policy)
        )
        old_policy = self.policy
        old_version = old_policy.policy_version
        now_mono = self._monotonic_fn()
        old_local_now = self._trusted_local_now(now_mono)
        old_is_weekend = old_local_now.weekday() >= 5
        old_today_quota_min = (
            old_policy.weekend_quota_min if old_is_weekend else old_policy.weekday_quota_min
        )

        self.policy = new_policy
        if self._explicit_local_tz is None:
            self._local_tz = _resolve_policy_tz(self.policy.timezone)

        new_local_now = self._trusted_local_now(now_mono)
        new_is_weekend = new_local_now.weekday() >= 5
        new_today_quota_min = (
            new_policy.weekend_quota_min if new_is_weekend else new_policy.weekday_quota_min
        )

        # Khi phu huynh chu dong HA han muc ngay xuong thap hon (vd 20p -> 1p), xoa bo
        # bonus_sec_today & unlock_override cu de han muc moi co hieu luc ngay lap tuc.
        if new_today_quota_min < old_today_quota_min:
            self._bonus_sec_today = 0.0
            self._unlock_override_until_mono = None
            LOGGER.info(
                "[L2][agent ] Daily quota tightened (%dm -> %dm); cleared prior bonus/override",
                old_today_quota_min,
                new_today_quota_min,
            )

        # Cho phep nhac lai neu phu huynh thay doi nguong/han muc.
        remaining = self.remaining_sec(now_mono)
        if remaining > 0 and not self._manual_lock:
            self._grace_deadline_mono = None
            self._lock_event_emitted = False
            self._warned_thresholds = {w for w in self._warned_thresholds if remaining <= w * 60.0}
        LOGGER.info(
            "[L2][agent ] Policy v%s -> v%s applied to timekeeper",
            old_version,
            self.policy.policy_version,
        )

    def sync_server_time(
        self,
        server_ts: str | datetime,
        now_mono: float | None = None,
    ) -> dict[str, Any] | None:
        """Dong bo moc thoi gian tin cay voi ``server_ts`` sau moi heartbeat (M6).

        Tra ve su kien canh bao neu dong ho Windows lech qua nguong so voi server.
        """
        mono = self._monotonic_fn() if now_mono is None else now_mono
        server_utc = _parse_utc_iso(server_ts)
        wall_utc = self._wall_clock_fn().astimezone(UTC)

        # Cap nhat diem neo tin cay theo gio server (khong cho gio lui gay giam quota).
        self._anchor_utc = server_utc
        self._anchor_mono = mono
        self._last_server_sync_utc = server_utc
        # Cho phep sang ngay moi ngay lap tuc khi server_ts xac nhan dung da qua 00:00.
        self._rollover_day_if_needed(self._trusted_local_now(mono))

        skew_sec = (wall_utc - server_utc).total_seconds()
        if abs(skew_sec) > self.clock_tamper_threshold_sec:
            self._clock_tamper_detected = True
            LOGGER.warning(
                "[L1][agent ] OS clock skew vs server_ts: %.1fs",
                skew_sec,
            )
            return self._make_event(
                event_type="quota_warning",
                subject="clock_skew",
                duration_sec=round(abs(skew_sec)),
                now_mono=mono,
            )
        return None

    def apply_command(
        self,
        cmd: str,
        *,
        minutes: int | None = None,
        set_by: str | None = None,
        now_mono: float | None = None,
    ) -> list[dict[str, Any]]:
        """Thuc thi lenh khan tu phu huynh (lock / unlock / add_time) trong < 5s (L5)."""
        mono = self._monotonic_fn() if now_mono is None else now_mono
        actor = (set_by or self.policy.set_by).strip() or "Phụ huynh"
        events: list[dict[str, Any]] = []

        if cmd == "lock":
            self._manual_lock = True
            self._unlock_override_until_mono = None
            self._grace_deadline_mono = None
            self._state = "locked"
            self._last_block = self._make_block_info(
                "Phụ huynh yêu cầu khóa máy ngay", set_by=actor
            )
            self._lock_event_emitted = True
            events.append(self._make_event("locked", "parent_lock", 0, mono))
            LOGGER.info("[L5][agent ] Executed urgent command LOCK by %s", actor)

        elif cmd == "unlock":
            was_locked = self._state == "locked"
            unlock_min = self.default_unlock_minutes if minutes is None else int(minutes)
            if unlock_min <= 0:
                raise ValueError("minutes cho lenh unlock phai > 0")
            self._manual_lock = False
            # Chi cap cua so tam unlock (mac dinh 30 phut) khi tre da het han muc ngay
            # hoac ngoai khung gio lich 7x48. Neu tre van con gio hop le (vd 15 phut) va
            # trong gio hoc/choi, chi go khoa thu cong de giu nguyen dung 15 phut con lai.
            local_now = self._trusted_local_now(mono)
            budget_rem = max(0.0, self._daily_budget_sec(local_now) - self._used_sec_today)
            needs_override = (budget_rem <= 0.0) or (not self._is_schedule_allowed(local_now))
            if needs_override:
                self._unlock_override_until_mono = mono + unlock_min * 60.0
            else:
                self._unlock_override_until_mono = None
            self._grace_deadline_mono = None
            self._lock_event_emitted = False
            self._state = "active"
            self._last_block = None
            if was_locked:
                self._last_mono = mono
                self._last_wall = self._wall_clock_fn().astimezone(UTC)
            events.append(
                self._make_event(
                    "override_granted",
                    "parent_unlock",
                    unlock_min * 60 if needs_override else 0,
                    mono,
                )
            )
            LOGGER.info(
                "[L5][agent ] Executed urgent command UNLOCK (override=%s, %d min) by %s",
                needs_override,
                unlock_min if needs_override else 0,
                actor,
            )

        elif cmd == "add_time":
            add_min = 15 if minutes is None else int(minutes)
            if add_min <= 0:
                raise ValueError("minutes cho lenh add_time phai > 0")
            was_locked = self._state == "locked"
            add_sec = add_min * 60
            # Neu tre da dung vuot han muc (vi du phu huynh ha quota xuong 1 phut sau khi
            # tre da dung 40 phut), bu phan vuot muc truoc khi cong +add_min de tre thuc su
            # nhan du dung +add_min phut ke tu thoi diem phu huynh cap them (khong bi 0 giay).
            local_now = self._trusted_local_now(mono)
            deficit = max(0.0, self._used_sec_today - self._daily_budget_sec(local_now))
            self._bonus_sec_today += deficit + add_sec
            # Neu dang ngoai khung gio lich 7x48 (vd sau 21:00) ma phu huynh chu dong bam
            # +15 phut, mo tam cua so lich dung bang so phut vua cap de tre dung duoc ngay
            # roi tu khoa lai khi het so phut do.
            if not self._is_schedule_allowed(local_now):
                base_until = (
                    self._unlock_override_until_mono
                    if self._unlock_override_until_mono is not None
                    and self._unlock_override_until_mono > mono
                    else mono
                )
                self._unlock_override_until_mono = base_until + add_sec
            self._manual_lock = False
            self._grace_deadline_mono = None
            self._lock_event_emitted = False
            self._state = "active"
            self._last_block = None
            if was_locked:
                self._last_mono = mono
                self._last_wall = self._wall_clock_fn().astimezone(UTC)
            # Xoa cac moc canh bao cao hon thoi gian con lai moi de nhac lai dung luc.
            rem = self.remaining_sec(mono)
            self._warned_thresholds = {w for w in self._warned_thresholds if rem <= w * 60.0}
            events.append(self._make_event("override_granted", "add_time", add_sec, mono))
            LOGGER.info(
                "[L5][agent ] Executed urgent command ADD_TIME +%d min by %s (rem=%.1fm)",
                add_min,
                actor,
                rem / 60.0,
            )

        else:
            raise ValueError(f"Lenh khong duoc Timekeeper ho tro: {cmd}")

        return events

    def tick(
        self,
        *,
        idle_sec: float = 0.0,
        screen_locked: bool = False,
    ) -> TickResult:
        """Cap nhat bo dem moi chu ky (khuyen nghi goi moi 1 giay tu Service).

        Tham so:
        - ``idle_sec``: so giay tre khong thao tac chuot/phim (tu Tray UI).
        - ``screen_locked``: True neu man hinh Windows dang o trang thai khoa.
        """
        now_mono = self._monotonic_fn()
        now_wall = self._wall_clock_fn().astimezone(UTC)
        events: list[dict[str, Any]] = []

        # 1. Kiem tra hanh vi chinh dong ho Windows truoc khi cap nhat last_mono/last_wall.
        tamper_event = self._check_clock_tampering(now_mono, now_wall)
        if tamper_event is not None:
            events.append(tamper_event)

        delta_mono = max(0.0, now_mono - self._last_mono)
        self._last_mono = now_mono
        self._last_wall = now_wall

        local_now = self._trusted_local_now(now_mono)
        self._rollover_day_if_needed(local_now)

        # 2. Kiem tra lenh khoa thu cong tu phu huynh (uu tien cao nhat).
        if self._manual_lock:
            self._state = "locked"
            if self._last_block is None:
                self._last_block = self._make_block_info("Phụ huynh yêu cầu khóa máy ngay")
            return TickResult(
                state="locked",
                remaining_sec=0.0,
                used_sec_today=self._used_sec_today,
                should_lock_now=not screen_locked,
                clock_tamper_detected=self._clock_tamper_detected,
                last_block=self._last_block,
                events=events,
            )

        # 3. Kiem tra het han offline (fail_open_limited vs fail_closed).
        offline_expired = self._is_offline_expired(now_mono)
        if offline_expired and self.policy.offline_mode == "fail_closed":
            self._state = "locked"
            self._last_block = self._make_block_info(
                f"Thiết bị mất kết nối quá {self.policy.offline_after_days} ngày"
            )
            if not self._lock_event_emitted:
                events.append(self._make_event("locked", "offline_expired", 0, now_mono))
                self._lock_event_emitted = True
            return TickResult(
                state="locked",
                remaining_sec=0.0,
                used_sec_today=self._used_sec_today,
                should_lock_now=not screen_locked,
                clock_tamper_detected=self._clock_tamper_detected,
                last_block=self._last_block,
                events=events,
            )

        # 4. Kiem tra lich tuan 7x48 (ngoai khung gio cho phep -> khoa trong <= 5s).
        schedule_allowed = self._is_schedule_allowed(local_now)
        unlock_override_active = self._has_active_unlock_override(now_mono)
        if not schedule_allowed and not unlock_override_active:
            if offline_expired and self.policy.offline_mode == "fail_open_limited":
                LOGGER.info(
                    "[L3][agent ] Offline > %d days (fail_open_limited): skip hard schedule lock",
                    self.policy.offline_after_days,
                )
            else:
                self._state = "locked"
                self._grace_deadline_mono = None
                self._last_block = self._make_block_info("Ngoài khung giờ cho phép theo lịch tuần")
                if not self._lock_event_emitted:
                    events.append(
                        self._make_event(
                            "locked",
                            "outside_schedule",
                            int(self._used_sec_today),
                            now_mono,
                        )
                    )
                    self._lock_event_emitted = True
                    LOGGER.info("[L3][agent ] Outside allowed 7x48 schedule; locking")
                return TickResult(
                    state="locked",
                    remaining_sec=0.0,
                    used_sec_today=self._used_sec_today,
                    should_lock_now=not screen_locked,
                    clock_tamper_detected=self._clock_tamper_detected,
                    last_block=self._last_block,
                    events=events,
                )

        # 5. Chi cong thoi gian su dung thuc khi tre dang hoat dong.
        is_idle = idle_sec >= self.idle_threshold_sec
        should_count = not screen_locked and not is_idle and self._state in ("active", "idle")
        if should_count:
            self._used_sec_today += delta_mono

        budget_sec = self._daily_budget_sec(local_now)
        remaining_sec = max(0.0, budget_sec - self._used_sec_today)
        if unlock_override_active and self._unlock_override_until_mono is not None:
            override_rem = max(0.0, self._unlock_override_until_mono - now_mono)
            # Khi ngoai khung gio lich 7x48 (vd sau 21:00), may se tu khoa ngay khi het
            # cua so mo tam override_rem (du han muc ngay van con 80 phut).
            remaining_sec = (
                override_rem if not schedule_allowed else max(remaining_sec, override_rem)
            )

        # 6. Neu van con han muc ngay -> phat canh bao 10 / 5 / 1 phut.
        if remaining_sec > 0.0 or unlock_override_active:
            self._grace_deadline_mono = None
            self._lock_event_emitted = False
            self._state = "idle" if (screen_locked or is_idle) else "active"

            if remaining_sec > 0.0:
                for threshold_min in self.policy.warnings_min:
                    if (
                        remaining_sec <= threshold_min * 60.0
                        and threshold_min not in self._warned_thresholds
                    ):
                        self._warned_thresholds.add(threshold_min)
                        events.append(
                            self._make_event(
                                event_type="quota_warning",
                                subject=f"quota_{threshold_min}m",
                                duration_sec=round(remaining_sec),
                                now_mono=now_mono,
                            )
                        )
                        LOGGER.info(
                            "[L3][agent ] Quota warning triggered: <= %d min left",
                            threshold_min,
                        )

            return TickResult(
                state=self._state,
                remaining_sec=remaining_sec,
                used_sec_today=self._used_sec_today,
                should_lock_now=False,
                clock_tamper_detected=self._clock_tamper_detected,
                last_block=self._last_block,
                events=events,
            )

        # 7. Da het han muc ngay -> xu ly an han 60 giay roi khoa (hoac fail_open_limited).
        if offline_expired and self.policy.offline_mode == "fail_open_limited":
            self._state = "active"
            self._last_block = self._make_block_info(
                "Hết giờ dùng hôm nay (đang ở chế độ ngoại tuyến có giới hạn)"
            )
            LOGGER.info(
                "[L3][agent ] Offline > %d days (fail_open_limited): skip hard quota lock",
                self.policy.offline_after_days,
            )
            return TickResult(
                state=self._state,
                remaining_sec=0.0,
                used_sec_today=self._used_sec_today,
                should_lock_now=False,
                clock_tamper_detected=self._clock_tamper_detected,
                last_block=self._last_block,
                events=events,
            )

        self._last_block = self._make_block_info("Đã hết thời gian sử dụng hôm nay")

        if self._grace_deadline_mono is None:
            self._grace_deadline_mono = now_mono + self.policy.grace_sec
            if self.policy.grace_sec > 0:
                self._state = "grace"
                events.append(
                    self._make_event(
                        event_type="quota_warning",
                        subject="grace_period",
                        duration_sec=self.policy.grace_sec,
                        now_mono=now_mono,
                    )
                )
                LOGGER.info(
                    "[L3][agent ] Daily quota reached; starting %ds grace period",
                    self.policy.grace_sec,
                )
                return TickResult(
                    state="grace",
                    remaining_sec=0.0,
                    used_sec_today=self._used_sec_today,
                    should_lock_now=False,
                    clock_tamper_detected=self._clock_tamper_detected,
                    last_block=self._last_block,
                    events=events,
                )

        if now_mono < self._grace_deadline_mono:
            self._state = "grace"
            return TickResult(
                state="grace",
                remaining_sec=0.0,
                used_sec_today=self._used_sec_today,
                should_lock_now=False,
                clock_tamper_detected=self._clock_tamper_detected,
                last_block=self._last_block,
                events=events,
            )

        # Het 60 giay an han -> chuyen sang trang thai khoa.
        self._state = "locked"
        if not self._lock_event_emitted:
            events.append(
                self._make_event(
                    event_type="locked",
                    subject="quota_exhausted",
                    duration_sec=round(self._used_sec_today),
                    now_mono=now_mono,
                )
            )
            self._lock_event_emitted = True
            LOGGER.info("[L3][agent ] Grace period finished; locking workstation")

        return TickResult(
            state="locked",
            remaining_sec=0.0,
            used_sec_today=self._used_sec_today,
            should_lock_now=not screen_locked,
            clock_tamper_detected=self._clock_tamper_detected,
            last_block=self._last_block,
            events=events,
        )

    # ------------------------------------------------------------------
    # Ham doc trang thai cho Heartbeat va Local IPC GET /status
    # ------------------------------------------------------------------

    @property
    def state(self) -> AgentState:
        """Trang thai hien tai: active | idle | grace | locked."""
        return self._state

    @property
    def used_sec_today(self) -> int:
        """Tong so giay su dung thuc trong ngay (gui len /heartbeat)."""
        return round(self._used_sec_today)

    @property
    def clock_tamper_detected(self) -> bool:
        """True neu da phat hien chinh gio he thong hoac lech gio lon."""
        return self._clock_tamper_detected

    def remaining_sec(self, now_mono: float | None = None) -> float:
        """So giay su dung con lai hom nay (0.0 neu da khoa/ngoai lich)."""
        mono = self._monotonic_fn() if now_mono is None else now_mono
        if self._manual_lock:
            return 0.0
        local_now = self._trusted_local_now(mono)
        schedule_allowed = self._is_schedule_allowed(local_now)
        unlock_override_active = self._has_active_unlock_override(mono)
        if (
            not schedule_allowed
            and not unlock_override_active
            and not (
                self._is_offline_expired(mono) and self.policy.offline_mode == "fail_open_limited"
            )
        ):
            return 0.0
        budget_rem = max(0.0, self._daily_budget_sec(local_now) - self._used_sec_today)
        if unlock_override_active and self._unlock_override_until_mono is not None:
            override_rem = max(0.0, self._unlock_override_until_mono - mono)
            return override_rem if not schedule_allowed else max(budget_rem, override_rem)
        return budget_rem

    def get_status(self, last_block_override: dict[str, str] | None = None) -> dict[str, Any]:
        """Tra ve payload JSON dung chuan GET /status (CONTRACT.md muc 5)."""
        now_mono = self._monotonic_fn()
        utc_now = self._trusted_utc_now(now_mono)
        local_now = utc_now.astimezone(self._local_tz)
        rem_sec = self.remaining_sec(now_mono)
        schedule_allowed = self._is_schedule_allowed(local_now)
        unlock_override_active = self._has_active_unlock_override(now_mono)

        # Tinh moc khoa gan nhat giua (het quota) va (het khung gio lich 7x48).
        next_candidates: list[datetime] = []
        if rem_sec > 0.0:
            next_candidates.append(utc_now + timedelta(seconds=rem_sec))
        elif self._grace_deadline_mono is not None and now_mono < self._grace_deadline_mono:
            next_candidates.append(
                utc_now + timedelta(seconds=self._grace_deadline_mono - now_mono)
            )
        if not (not schedule_allowed and unlock_override_active):
            sched_lock = self._next_schedule_lock_utc(local_now)
            if sched_lock is not None:
                if unlock_override_active and self._unlock_override_until_mono is not None:
                    override_until_utc = utc_now + timedelta(
                        seconds=max(0.0, self._unlock_override_until_mono - now_mono)
                    )
                    sched_lock = max(sched_lock, override_until_utc)
                next_candidates.append(sched_lock)
        next_lock_at = _format_utc_iso(min(next_candidates)) if next_candidates else None

        # Bao dam khi remaining_min == 0 luon co du {subject, reason, set_by}
        # de Tray UI cua Tuan luon giai thich ro cho tre (NT4).
        effective_block = last_block_override or self._last_block
        if rem_sec <= 0.0 and effective_block is None:
            effective_block = self._make_block_info("Đã hết thời gian sử dụng cho phép")

        return {
            "remaining_min": round(rem_sec / 60.0, 4),
            "state": self._state,
            "next_lock_at": next_lock_at,
            "last_block": effective_block,
        }

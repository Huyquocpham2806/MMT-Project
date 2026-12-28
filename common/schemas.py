"""Shared Pydantic v2 data models enforcing docs/CONTRACT.md (v1.0)."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Role(str, Enum):
    """Supported user roles on OGK Server."""

    PARENT = "parent"
    CHILD_VIEW = "child_view"
    ADMIN = "admin"


class EventType(str, Enum):
    """Allowed telemetry event types (AGENTS.md constraint #4)."""

    APP_START = "app_start"
    APP_STOP = "app_stop"
    DOMAIN_QUERY = "domain_query"
    BLOCKED_APP = "blocked_app"
    BLOCKED_DOMAIN = "blocked_domain"
    QUOTA_WARNING = "quota_warning"
    LOCKED = "locked"
    UNLOCK_REQUEST = "unlock_request"
    OVERRIDE_GRANTED = "override_granted"


class RegisterRequest(BaseModel):
    """Parent registration payload (password >= 10 chars)."""

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=10, max_length=128)
    display_name: str = Field(default="", max_length=100)


class LoginRequest(BaseModel):
    """Parent login payload."""

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class TokenRefreshRequest(BaseModel):
    """Device access token refresh payload."""

    refresh_token: str = Field(min_length=16, max_length=2048)


class ChildCreateRequest(BaseModel):
    """Create child profile payload."""

    name: str = Field(min_length=1, max_length=100)
    age_group: Literal["6-11"] = "6-11"


class EnrollCodeRequest(BaseModel):
    """Generate 8-char enrollment code for a child."""

    child_id: str = Field(min_length=3, max_length=64)


class EnrollRequest(BaseModel):
    """Device enrollment request sent by Windows Agent."""

    code: str = Field(min_length=8, max_length=8)
    fingerprint: str = Field(min_length=8, max_length=256)
    hostname: str = Field(min_length=1, max_length=128)


class EnrollResponse(BaseModel):
    """Credentials returned once upon successful enrollment."""

    device_id: str
    child_id: str
    access_token: str
    refresh_token: str
    secret_device: str
    policy_version: int


class CommandItem(BaseModel):
    """Urgent command pushed via WebSocket or delivered in heartbeat."""

    id: str
    cmd: Literal["lock", "unlock", "add_time", "purge"]
    minutes: int | None = None


class HeartbeatRequest(BaseModel):
    """60-second device heartbeat payload."""

    device_id: str = Field(min_length=3, max_length=64)
    policy_version: int = Field(ge=0)
    used_sec_today: int = Field(ge=0)
    state: Literal["active", "idle", "locked", "grace"] = "active"
    agent_ts: datetime


class HeartbeatResponse(BaseModel):
    """Server heartbeat reply with current version, server UTC time, and commands."""

    policy_version: int
    server_ts: datetime
    clock_skew_sec: float
    commands: list[CommandItem] = Field(default_factory=list)


class DailyQuota(BaseModel):
    """Weekday and weekend screen-time budgets in minutes."""

    weekday: int = Field(ge=1, le=720, default=90)
    weekend: int = Field(ge=1, le=720, default=120)


class AppRuleItem(BaseModel):
    """Application rule supporting both executable name and SHA-256 hash."""

    name: str = Field(min_length=1, max_length=128)
    sha256: str = Field(default="", max_length=64)
    reason: str = Field(min_length=1, max_length=256)


class AppRules(BaseModel):
    """Application filtering rules."""

    mode: Literal["blocklist", "allowlist"] = "blocklist"
    items: list[AppRuleItem] = Field(default_factory=list)


class DomainRules(BaseModel):
    """Domain and category filtering rules."""

    blocked: list[str] = Field(default_factory=list)
    allowed: list[str] = Field(default_factory=list)
    blocked_categories: list[str] = Field(
        default_factory=lambda: ["games", "social", "inappropriate"]
    )


class OfflineRule(BaseModel):
    """Offline fallback behavior on child device."""

    mode: Literal["fail_open_limited", "fail_closed"] = "fail_open_limited"
    after_days: int = Field(ge=1, le=30, default=3)


class PolicyUpdateInput(BaseModel):
    """Policy fields configurable by parent via PUT /children/{id}/policy."""

    age_group: Literal["6-11"] = "6-11"
    set_by: str | None = Field(default=None, max_length=100)
    daily_quota_min: DailyQuota = Field(default_factory=DailyQuota)
    schedule: list[list[int]]
    warnings_min: list[int] = Field(default_factory=lambda: [10, 5, 1])
    grace_sec: int = Field(ge=15, le=300, default=60)
    app_rules: AppRules = Field(default_factory=AppRules)
    domain_rules: DomainRules = Field(default_factory=DomainRules)
    safesearch: bool = True
    exempt: list[str] = Field(default_factory=lambda: ["school.example.edu.vn", "111.gov.vn"])
    offline: OfflineRule = Field(default_factory=OfflineRule)

    @field_validator("schedule")
    @classmethod
    def validate_schedule_matrix(cls, value: list[list[int]]) -> list[list[int]]:
        """Ensure schedule is strictly a 7x48 matrix of 0/1 values."""
        if len(value) != 7:
            raise ValueError("schedule must have exactly 7 days")
        for row in value:
            if len(row) != 48 or any(cell not in (0, 1) for cell in row):
                raise ValueError("each day in schedule must have 48 slots of 0 or 1")
        return value


def default_schedule_6_11() -> list[list[int]]:
    """Default 7x48 schedule for ages 6-11: allowed 07:00-21:00 (slots 14..41)."""
    day_row = [1 if 14 <= slot < 42 else 0 for slot in range(48)]
    return [list(day_row) for _ in range(7)]


def build_default_policy(
    policy_id: str,
    child_id: str,
    set_by: str,
    version: int = 1,
) -> dict:
    """Create a sensible default policy dict for a newly created 6-11 child profile."""
    return {
        "policy_id": policy_id,
        "policy_version": version,
        "child_id": child_id,
        "age_group": "6-11",
        "set_by": set_by,
        "set_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "daily_quota_min": {"weekday": 90, "weekend": 120},
        "schedule": default_schedule_6_11(),
        "warnings_min": [10, 5, 1],
        "grace_sec": 60,
        "app_rules": {"mode": "blocklist", "items": []},
        "domain_rules": {
            "blocked": [],
            "allowed": ["wikipedia.org"],
            "blocked_categories": ["games", "social", "inappropriate"],
        },
        "safesearch": True,
        "exempt": ["school.example.edu.vn", "111.gov.vn"],
        "offline": {"mode": "fail_open_limited", "after_days": 3},
    }


class EventItem(BaseModel):
    """Strict 7-field telemetry event plus idempotency_key for dedup."""

    # AGENTS.md constraints #1 & #4: forbid extra fields (e.g., window_title, url, keystrokes).
    model_config = ConfigDict(extra="forbid")

    idempotency_key: str = Field(min_length=8, max_length=64)
    ts: datetime
    device_id: str = Field(min_length=3, max_length=64)
    child_id: str = Field(min_length=3, max_length=64)
    type: EventType
    subject: str = Field(min_length=1, max_length=128)
    duration_sec: int = Field(ge=0, le=86400)
    policy_id: str = Field(min_length=1, max_length=64)

    @field_validator("subject")
    @classmethod
    def reject_full_url(cls, value: str) -> str:
        """Enforce data minimization: never accept full URLs, paths, or query strings."""
        cleaned = value.strip()
        forbidden = ("http://", "https://", "/", "?", "&")
        if any(token in cleaned.lower() for token in forbidden):
            raise ValueError("subject must be app name or 2nd-level domain, not a URL")
        return cleaned


class EventBatchRequest(BaseModel):
    """Batch upload of offline-buffered or real-time events."""

    events: list[EventItem] = Field(min_length=1, max_length=500)


class ParentCommandRequest(BaseModel):
    """Urgent parent command sent over WebSocket."""

    cmd: Literal["lock", "unlock", "add_time"]
    minutes: int | None = Field(default=None, ge=1, le=180)


class ChildRequestCreate(BaseModel):
    """Child transparency request ('more_time' or 'unblock')."""

    kind: Literal["more_time", "unblock"]
    subject: str = Field(default="", max_length=128)
    note: str = Field(default="", max_length=500)


class ParentRequestRespond(BaseModel):
    """Parent decision on a child's request (minutes=0 means unlock-only without adding bonus)."""

    decision: Literal["approved", "rejected"]
    minutes: int | None = Field(default=15, ge=0, le=180)
    reply: str = Field(default="", max_length=500)

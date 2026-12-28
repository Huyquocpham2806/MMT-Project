"""L3 presentation logic; never reads keyboard contents or window titles."""

from __future__ import annotations

import ctypes
import json
import logging
import math
import os
import re
import time
from ctypes import wintypes
from http.client import HTTPException
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

LOGGER = logging.getLogger(__name__)

PRIVACY = (
    "OGK giúp em và bố mẹ cùng quản lý thời gian.\n\n"
    "OGK chỉ ghi tên ứng dụng, tên miền, thời gian dùng và lúc sử dụng.\n"
    "OGK không đọc tin nhắn, bài làm, phím em gõ hay chụp màn hình.\n"
    "Khi chặn, em được biết lý do và ai đặt luật.\n"
    "Biểu tượng OGK luôn hiện để em biết ứng dụng đang chạy."
)

_ALLOWED_COLLECTED_FIELDS = frozenset(
    {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
)
_URL_RE = re.compile(r"https?://|www\.", re.IGNORECASE)


def block_explanation(block: object) -> str:
    """Never present an unattributed block or invent a parent's identity."""
    if not isinstance(block, dict) or not all(
        isinstance(block.get(key), str) and block[key].strip()
        for key in ("subject", "reason", "set_by")
    ):
        raise ValueError("Cần đủ tên, lý do và người đặt luật khi chặn")
    return (
        f"Ứng dụng/trang: {block['subject']}\n"
        f"Lý do: {block['reason']}\nAi đặt luật: {block['set_by']}"
    )


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(
        self,
        req: Request,
        fp: object,
        code: int,
        msg: str,
        headers: object,
        newurl: str,
    ) -> None:
        # Refuse before a token or child data can leave the loopback service.
        raise ValueError("Không chấp nhận chuyển hướng local API")


class LocalClient:
    def __init__(self, token: str) -> None:
        # A local IPC token prevents unauthenticated local processes reading/writing child state.
        if not token or any(char.isspace() for char in token):
            raise ValueError("Cần OGK_LOCAL_TOKEN hợp lệ")
        self.token = token
        # Never route child data through an environment-configured HTTP proxy.
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def _auth_headers(self) -> dict[str, str]:
        # Send both X-OGK-Local-Token (CONTRACT v1.0) and Authorization: Bearer (Service compatibility).
        return {
            "Authorization": f"Bearer {self.token}",
            "X-OGK-Local-Token": self.token,
            "Accept": "application/json",
        }

    def _read_json_object(
        self, request: Request, *, timeout: float = 2, label: str = "Local API"
    ) -> dict:
        with self.opener.open(request, timeout=timeout) as response:
            if response.geturl() != request.full_url:
                raise ValueError("Không chấp nhận chuyển hướng local API")
            status_code = getattr(response, "status", 200)
            if isinstance(status_code, int) and not 200 <= status_code < 300:
                raise ValueError(f"{label} trả mã không hợp lệ")
            payload = response.read(65537)
            if len(payload) > 65536:
                raise ValueError(f"{label} vượt kích thước cho phép")
            result = json.loads(payload)
        if not isinstance(result, dict):
            raise ValueError(f"{label} phải là object")  # noqa: TRY004
        return result

    def status(self) -> dict:
        request = Request(
            "http://127.0.0.1:47800/status",
            headers=self._auth_headers(),
        )
        return self._read_json_object(request, timeout=2, label="Status")

    def report_idle(self, idle_sec: float) -> dict:
        """Send non-negative elapsed idle seconds to Local Service POST /idle."""
        if (
            isinstance(idle_sec, bool)
            or not isinstance(idle_sec, (int, float))
            or not math.isfinite(idle_sec)
            or idle_sec < 0
        ):
            raise ValueError("idle_sec phải là số không âm hợp lệ")
        # Never send tray_visible=false over HTTP IPC (F-01 defense-in-depth).
        body = json.dumps({"idle_sec": float(idle_sec)}).encode("utf-8")
        request = Request(
            "http://127.0.0.1:47800/idle",
            method="POST",
            headers={**self._auth_headers(), "Content-Type": "application/json"},
            data=body,
        )
        return self._read_json_object(request, timeout=2, label="Idle")

    def transparency(self) -> dict:
        """Fetch live transparency fields and today's summary from GET /transparency."""
        request = Request(
            "http://127.0.0.1:47800/transparency",
            headers=self._auth_headers(),
        )
        return self._read_json_object(request, timeout=2, label="Transparency")


def _finite_non_negative(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value < 0:
        return None
    return float(value)


def format_transparency(report: object | None) -> str:
    """Render child-friendly transparency text plus live today_summary when available."""
    if not isinstance(report, dict):
        return f"{PRIVACY}\n\n(Chưa kết nối được dịch vụ OGK để tải thống kê trực tiếp hôm nay.)"

    lines = [PRIVACY]
    summary = report.get("today_summary")
    if isinstance(summary, dict):
        summary_lines: list[str] = []
        used_sec = _finite_non_negative(summary.get("used_sec_today"))
        if used_sec is not None:
            summary_lines.append(f"- Đã dùng hôm nay: {used_sec / 60:.1f} phút")
        remaining = _finite_non_negative(summary.get("remaining_min"))
        if remaining is not None:
            summary_lines.append(f"- Thời gian còn lại: {remaining:.1f} phút")
        blocked = summary.get("blocked_count")
        if isinstance(blocked, int) and not isinstance(blocked, bool) and blocked >= 0:
            summary_lines.append(f"- Số lần bị chặn hôm nay: {blocked}")
        set_by = summary.get("set_by")
        if (
            isinstance(set_by, str)
            and set_by.strip()
            and len(set_by.strip()) <= 80
            and not _URL_RE.search(set_by)
        ):
            summary_lines.append(f"- Người đặt luật: {set_by.strip()}")
        policy_version = summary.get("policy_version")
        if (
            isinstance(policy_version, int)
            and not isinstance(policy_version, bool)
            and policy_version >= 0
        ):
            summary_lines.append(f"- Phiên bản luật đang áp dụng: v{policy_version}")
        if summary_lines:
            lines.append("\nThống kê trực tiếp hôm nay:")
            lines.extend(summary_lines)

    collected = report.get("collected_fields")
    if isinstance(collected, list):
        safe_fields = [
            item
            for item in collected
            if isinstance(item, str) and item in _ALLOWED_COLLECTED_FIELDS
        ]
        if safe_fields:
            lines.append(f"\n7 trường dữ liệu hệ thống ghi nhận: {', '.join(safe_fields)}")

    return "\n".join(lines)


def format_remaining_display(remaining_min: float, state: str | None = None) -> str:
    """Format remaining screen time into friendly Vietnamese for children 6-11."""
    if state == "locked":
        return "Đang tạm khóa"
    if (
        isinstance(remaining_min, bool)
        or not isinstance(remaining_min, (int, float))
        or not math.isfinite(remaining_min)
        or remaining_min <= 0
    ):
        return "0 phút"
    total_sec = math.ceil(remaining_min * 60)
    if total_sec < 60:
        return f"{total_sec} giây"
    total_min = math.ceil(remaining_min)
    if total_min < 5:
        mins, secs = divmod(total_sec, 60)
        return f"{mins} phút {secs:02d} giây" if secs else f"{mins} phút"
    hours, mins = divmod(total_min, 60)
    if hours > 0:
        return f"{hours} giờ {mins} phút" if mins else f"{hours} giờ"
    return f"{total_min} phút"


def format_state_badge(state: str | None) -> tuple[str, str]:
    """Return (Vietnamese label, semantic tone) for the agent runtime state."""
    mapping = {
        "active": ("Đang hoạt động", "ok"),
        "idle": ("Đang nghỉ (rảnh)", "muted"),
        "grace": ("Sắp hết giờ (60s)", "warn"),
        "locked": ("Đang tạm khóa", "danger"),
    }
    return mapping.get(str(state or "").strip().lower(), ("Đang kết nối…", "muted"))


def fetch_transparency_report(client: LocalClient | None = None) -> dict | None:
    """Fetch raw GET /transparency JSON safely without crashing UI or logging tokens."""
    try:
        active_client = client or LocalClient(os.environ.get("OGK_LOCAL_TOKEN", ""))
        return active_client.transparency()
    except (OSError, ValueError, HTTPException):
        LOGGER.warning("[L3][agent] Transparency summary unavailable")
        return None


def fetch_transparency_text(client: LocalClient | None = None) -> str:
    """Read GET /transparency safely without logging tokens or crashing the UI."""
    return format_transparency(fetch_transparency_report(client))


def idle_seconds() -> float:
    """Get elapsed idle time only, without capturing input content."""
    if os.name != "nt":
        raise OSError("Chỉ hỗ trợ phiên người dùng Windows")

    class LastInput(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.UINT), ("dwTime", wintypes.DWORD)]

    info = LastInput()
    info.cbSize = ctypes.sizeof(info)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.GetLastInputInfo.argtypes = [ctypes.POINTER(LastInput)]
    user32.GetLastInputInfo.restype = wintypes.BOOL
    kernel32.GetTickCount.restype = wintypes.DWORD
    kernel32.GetTickCount.argtypes = []
    if not user32.GetLastInputInfo(ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    return ((kernel32.GetTickCount() - info.dwTime) & 0xFFFFFFFF) / 1000


def lock_workstation() -> None:
    if os.name != "nt":
        raise OSError("Chỉ khóa trong phiên Windows của trẻ")
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.LockWorkStation.argtypes = []
    user32.LockWorkStation.restype = wintypes.BOOL
    if not user32.LockWorkStation():
        raise ctypes.WinError(ctypes.get_last_error())


class Countdown:
    """One warning per threshold and one lock per exhausted-quota episode."""

    def __init__(self) -> None:
        self.previous: float | None = None
        self.warned: set[int] = set()
        self.deadline: float | None = None
        self.locked = False

    def update(self, status: dict, now: float | None = None) -> tuple[str, list[str], bool]:
        now = time.monotonic() if now is None else now
        remaining = status.get("remaining_min")
        if isinstance(remaining, bool) or not isinstance(remaining, (int, float)):
            raise ValueError("Thiếu remaining_min hợp lệ")  # noqa: TRY004
        if not math.isfinite(remaining) or remaining < 0:
            raise ValueError("remaining_min ngoài giới hạn")
        notices = []
        if self.previous is not None and remaining > self.previous:
            self.warned.clear()
        if remaining > 0:
            self.deadline = None
            self.locked = False
            crossed = [n for n in (10, 5, 1) if remaining <= n and n not in self.warned]
            self.warned.update(crossed)
            if crossed:
                notices.append(f"Em còn {math.ceil(remaining)} phút. Nhớ lưu bài nhé!")
            label = f"Còn {math.ceil(remaining * 60)} giây sử dụng"
        else:
            if self.deadline is None:
                self.deadline = now + 60
                notices.append("Đã hết giờ. Em có 60 giây để lưu bài trước khi khóa máy.")
            label = f"Lưu bài: còn {max(0, math.ceil(self.deadline - now))} giây"
        self.previous = remaining
        should_lock = (
            remaining == 0
            and not self.locked
            and self.deadline is not None
            and now >= self.deadline
            and status.get("state") != "locked"
        )
        return label, notices, should_lock

"""L3 presentation logic; never reads keyboard contents or window titles."""

from __future__ import annotations

import ctypes
import json
import math
import os
import time
from ctypes import wintypes
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

PRIVACY = (
    "OGK giúp em và bố mẹ cùng quản lý thời gian.\n\n"
    "OGK chỉ ghi tên ứng dụng, tên miền, thời gian dùng và lúc sử dụng.\n"
    "OGK không đọc tin nhắn, bài làm, phím em gõ hay chụp màn hình.\n"
    "Khi chặn, em được biết lý do và ai đặt luật.\n"
    "Biểu tượng OGK luôn hiện để em biết ứng dụng đang chạy."
)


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
        # A local bearer token prevents other user-session apps reading child status.
        if not token or any(char.isspace() for char in token):
            raise ValueError("Cần OGK_LOCAL_TOKEN hợp lệ")
        self.token = token
        # Never route child data through an environment-configured HTTP proxy.
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def status(self) -> dict:
        request = Request(
            "http://127.0.0.1:47800/status",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        with self.opener.open(request, timeout=2) as response:
            if response.geturl() != request.full_url:
                raise ValueError("Không chấp nhận chuyển hướng local API")
            payload = response.read(65537)
            if len(payload) > 65536:
                raise ValueError("Status vượt kích thước cho phép")
            result = json.loads(payload)
        if not isinstance(result, dict):
            raise ValueError("Status phải là object")
        return result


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
            raise ValueError("Thiếu remaining_min hợp lệ")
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

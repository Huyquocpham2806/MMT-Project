"""Child-initiated requests only; never collect input outside the explicit form."""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from http.client import HTTPException
from typing import TYPE_CHECKING
from urllib.request import Request

from agent.tray.l3 import LocalClient

LOGGER = logging.getLogger(__name__)

if TYPE_CHECKING:
    from tkinter import Misc


def request_payload(kind: str, subject: str, note: str) -> dict[str, str]:
    if kind not in {"more_time", "unblock"}:
        raise ValueError("Loại yêu cầu không hợp lệ")
    subject, note = subject.strip().lower(), note.strip()
    if not note or len(note) > 500 or re.search(r"https?://|www\.", note, re.IGNORECASE):
        raise ValueError("Em hãy viết lý do từ 1–500 ký tự, không ghi URL hay mật khẩu.")
    if kind == "more_time":
        subject = ""
    else:
        app = re.fullmatch(r"[\w .-]+\.exe", subject, re.IGNORECASE)
        domain = re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", subject)
        parts = subject.split(".")
        domain = bool(
            domain
            and len(subject) <= 253
            and all(len(p) <= 63 and not p.startswith("-") and not p.endswith("-") for p in parts)
            and re.fullmatch(r"[a-z]{2,63}", parts[-1])
            and (
                len(parts) == 2
                or (len(parts) == 3 and re.search(r"\.(edu|gov|com|net|org)\.vn$", subject))
            )
        )
        if not app and not domain:
            raise ValueError("Chỉ ghi tên app.exe hoặc tên miền như example.test, không ghi URL.")
    return {"kind": kind, "subject": subject, "note": note}


class RequestClient(LocalClient):
    def send_request(self, payload: dict[str, str]) -> None:
        # Reuse the local auth headers, proxy bypass and redirect rejection from L3.
        request = Request(
            "http://127.0.0.1:47800/request",
            method="POST",
            headers={
                **self._auth_headers(),
                "Content-Type": "application/json",
            },
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )
        with self.opener.open(request, timeout=3) as response:
            if response.geturl() != request.full_url or not 200 <= response.status < 300:
                raise ValueError("Local Service chưa nhận yêu cầu")


@dataclass(frozen=True)
class SendResult:
    ok: bool
    message: str


def send_child_request(
    kind: str, subject: str, note: str, client: RequestClient | None = None
) -> SendResult:
    try:
        payload = request_payload(kind, subject, note)
    except ValueError as error:
        return SendResult(False, str(error))
    try:
        if client is None:
            client = RequestClient(os.environ.get("OGK_LOCAL_TOKEN", ""))
        client.send_request(payload)
    except (OSError, ValueError, HTTPException):
        # Never log tokens, child-written notes or the server's raw response.
        LOGGER.warning("[L5][agent] Child request failed; delivery unconfirmed")
        return SendResult(
            False,
            "Chưa xác nhận gửi được. Em hãy kiểm tra với bố mẹ trước khi thử lại để tránh gửi trùng.",
        )
    LOGGER.info("[L5][agent] Local Service accepted child request")
    return SendResult(
        True,
        "Service trên máy đã nhận yêu cầu của em. Chưa xác nhận bố mẹ đã nhận hoặc đồng ý.",
    )


_THEME = {
    "bg": "#f5f7f2",
    "surface": "#fffefb",
    "soft": "#edf3e9",
    "soft_hover": "#dfead8",
    "primary": "#27644d",
    "primary_hover": "#1b503a",
    "ink": "#263e34",
    "muted": "#53685a",
    "line": "#d8e1d4",
    "ok_bg": "#e2eedb",
    "ok_fg": "#245638",
    "danger_bg": "#fde6e4",
    "danger_fg": "#9c2b23",
}


def _bind_hover(widget: object, normal_bg: str, hover_bg: str) -> None:
    widget.bind("<Enter>", lambda _e: widget.configure(bg=hover_bg))  # type: ignore[attr-defined]
    widget.bind("<Leave>", lambda _e: widget.configure(bg=normal_bg))  # type: ignore[attr-defined]


def install_request_ui(
    root: Misc,
    last_block: Callable[[], dict | None],
    *,
    parent_frame: Misc | None = None,
) -> Callable[[str, str | None], None]:
    """All Tk changes stay on its UI thread; HTTP runs on a daemon worker."""
    import tkinter as tk

    font_family = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
    container = parent_frame if parent_frame is not None else root

    def open_form(kind: str, preset_subject: str | None = None) -> None:
        is_more_time = kind == "more_time"
        popup = tk.Toplevel(root)
        popup.title(
            "OGK · Xin thêm giờ" if is_more_time else "OGK · Báo trang/ứng dụng bị chặn nhầm"
        )
        popup.configure(bg=_THEME["bg"])
        popup.resizable(False, False)
        popup.transient(root)

        header = tk.Frame(popup, bg=_THEME["primary"], padx=20, pady=14)
        header.pack(fill="x")
        tk.Label(
            header,
            text="Xin thêm thời gian" if is_more_time else "Báo bị chặn nhầm",
            bg=_THEME["primary"],
            fg="#fffefb",
            font=(font_family, 13, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            header,
            text="Viết lời nhắn ngắn gửi bố mẹ (không ghi mật khẩu hay thông tin riêng tư).",
            bg=_THEME["primary"],
            fg="#dcece2",
            font=(font_family, 9),
            anchor="w",
            wraplength=380,
            justify="left",
        ).pack(fill="x", pady=(2, 0))

        body = tk.Frame(popup, bg=_THEME["bg"], padx=20, pady=16)
        body.pack(fill="both", expand=True)

        subject = tk.Entry(
            body,
            width=44,
            font=(font_family, 10),
            bg=_THEME["surface"],
            fg=_THEME["ink"],
            relief="solid",
            bd=1,
            highlightthickness=1,
            highlightbackground=_THEME["line"],
            highlightcolor=_THEME["primary"],
        )
        if not is_more_time:
            tk.Label(
                body,
                text="Tên ứng dụng (.exe) hoặc tên miền (vd: wikipedia.org)",
                bg=_THEME["bg"],
                fg=_THEME["ink"],
                font=(font_family, 10, "bold"),
                anchor="w",
            ).pack(fill="x", pady=(0, 6))
            subject.pack(fill="x", ipady=6, pady=(0, 12))
            block = last_block()
            candidate_subject = (
                preset_subject
                if isinstance(preset_subject, str) and preset_subject.strip()
                else (block.get("subject") if isinstance(block, dict) else None)
            )
            if isinstance(candidate_subject, str):
                # Pre-fill only a valid minimal subject; never copy a full URL.
                try:
                    clean = request_payload("unblock", candidate_subject, "Kiểm tra")
                    subject.insert(0, clean["subject"])
                except ValueError:
                    pass
        else:
            subject.configure(state="disabled")

        tk.Label(
            body,
            text="Chọn nhanh lý do hoặc tự viết bên dưới:",
            bg=_THEME["bg"],
            fg=_THEME["ink"],
            font=(font_family, 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(0, 6))

        presets = (
            (
                "Em đang làm bài tập, xin thêm 15 phút ạ",
                "Em cần thêm giờ học trực tuyến",
                "Em sắp hoàn thành bài rồi ạ",
            )
            if is_more_time
            else (
                "Trang này phục vụ học tập của em",
                "Em xin phép bố mẹ mở chặn trang này một lát ạ",
                "Em cần ứng dụng này để làm bài tập",
            )
        )
        chips = tk.Frame(body, bg=_THEME["bg"])
        chips.pack(fill="x", pady=(0, 10))

        note = tk.Text(
            body,
            width=44,
            height=4,
            wrap="word",
            font=(font_family, 10),
            bg=_THEME["surface"],
            fg=_THEME["ink"],
            relief="solid",
            bd=1,
            padx=8,
            pady=8,
            highlightthickness=1,
            highlightbackground=_THEME["line"],
            highlightcolor=_THEME["primary"],
        )

        def fill_preset(text_val: str) -> None:
            note.delete("1.0", "end")
            note.insert("1.0", text_val)

        for preset in presets:
            chip = tk.Button(
                chips,
                text=preset,
                command=lambda t=preset: fill_preset(t),
                bg=_THEME["soft"],
                fg=_THEME["ink"],
                activebackground=_THEME["soft_hover"],
                activeforeground=_THEME["ink"],
                font=(font_family, 9),
                relief="flat",
                bd=0,
                padx=10,
                pady=5,
                cursor="hand2",
                anchor="w",
            )
            chip.pack(fill="x", pady=2)
            _bind_hover(chip, _THEME["soft"], _THEME["soft_hover"])

        note.pack(fill="x", pady=(2, 10))

        message = tk.StringVar()
        msg_label = tk.Label(
            body,
            textvariable=message,
            wraplength=380,
            justify="left",
            bg=_THEME["bg"],
            fg=_THEME["muted"],
            font=(font_family, 9),
            anchor="w",
            padx=8,
            pady=6,
        )
        msg_label.pack(fill="x", pady=(0, 10))

        pending = False
        results: queue.Queue[SendResult] = queue.Queue(maxsize=1)

        def submit() -> None:
            nonlocal pending
            if pending:
                return
            try:
                payload = request_payload(kind, subject.get(), note.get("1.0", "end-1c"))
            except ValueError as error:
                msg_label.configure(bg=_THEME["danger_bg"], fg=_THEME["danger_fg"])
                message.set(str(error))
                return
            pending = True
            button.configure(state="disabled")
            msg_label.configure(bg=_THEME["soft"], fg=_THEME["ink"])
            message.set("Đang gửi yêu cầu tới bố mẹ…")

            def worker() -> None:
                results.put(send_child_request(**payload))

            def finish() -> None:
                nonlocal pending
                if not popup.winfo_exists():
                    pending = False
                    return
                try:
                    result = results.get_nowait()
                except queue.Empty:
                    popup.after(100, finish)
                    return
                pending = False
                if result.ok:
                    msg_label.configure(bg=_THEME["ok_bg"], fg=_THEME["ok_fg"])
                else:
                    msg_label.configure(bg=_THEME["danger_bg"], fg=_THEME["danger_fg"])
                    button.configure(state="normal")
                message.set(result.message)

            threading.Thread(target=worker, daemon=True).start()
            popup.after(100, finish)

        actions = tk.Frame(body, bg=_THEME["bg"])
        actions.pack(fill="x")
        button = tk.Button(
            actions,
            text="Gửi yêu cầu cho bố mẹ",
            command=submit,
            bg=_THEME["primary"],
            fg="#fffefb",
            activebackground=_THEME["primary_hover"],
            activeforeground="#fffefb",
            font=(font_family, 10, "bold"),
            relief="flat",
            bd=0,
            padx=16,
            pady=10,
            cursor="hand2",
        )
        button.pack(side="left", fill="x", expand=True, padx=(0, 8))
        _bind_hover(button, _THEME["primary"], _THEME["primary_hover"])

        close_btn = tk.Button(
            actions,
            text="Đóng",
            command=popup.destroy,
            bg=_THEME["soft"],
            fg=_THEME["ink"],
            activebackground=_THEME["soft_hover"],
            activeforeground=_THEME["ink"],
            font=(font_family, 10),
            relief="flat",
            bd=0,
            padx=16,
            pady=10,
            cursor="hand2",
        )
        close_btn.pack(side="right")
        _bind_hover(close_btn, _THEME["soft"], _THEME["soft_hover"])

    more_btn = tk.Button(
        container,
        text="Xin thêm giờ",
        command=lambda: open_form("more_time"),
        bg=_THEME["primary"],
        fg="#fffefb",
        activebackground=_THEME["primary_hover"],
        activeforeground="#fffefb",
        font=(font_family, 11, "bold"),
        relief="flat",
        bd=0,
        pady=11,
        cursor="hand2",
    )
    more_btn.pack(fill="x", pady=(0, 8))
    _bind_hover(more_btn, _THEME["primary"], _THEME["primary_hover"])

    unblock_btn = tk.Button(
        container,
        text="Em nghĩ trang / ứng dụng bị chặn nhầm",
        command=lambda: open_form("unblock"),
        bg=_THEME["soft"],
        fg=_THEME["primary"],
        activebackground=_THEME["soft_hover"],
        activeforeground=_THEME["primary_hover"],
        font=(font_family, 10, "bold"),
        relief="solid",
        bd=1,
        highlightthickness=0,
        pady=10,
        cursor="hand2",
    )
    unblock_btn.pack(fill="x", pady=(0, 8))
    _bind_hover(unblock_btn, _THEME["soft"], _THEME["soft_hover"])
    return open_form

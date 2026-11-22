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
    if (
        not note
        or len(note) > 500
        or re.search(r"https?://|www\.", note, re.IGNORECASE)
    ):
        raise ValueError(
            "Em hãy viết lý do từ 1–500 ký tự, không ghi URL hay mật khẩu."
        )
    if kind == "more_time":
        subject = ""
    else:
        app = re.fullmatch(r"[\w .-]+\.exe", subject, re.IGNORECASE)
        domain = re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", subject)
        parts = subject.split(".")
        domain = bool(
            domain
            and len(subject) <= 253
            and all(
                len(p) <= 63 and not p.startswith("-") and not p.endswith("-")
                for p in parts
            )
            and re.fullmatch(r"[a-z]{2,63}", parts[-1])
            and (
                len(parts) == 2
                or (
                    len(parts) == 3
                    and re.search(r"\.(edu|gov|com|net|org)\.vn$", subject)
                )
            )
        )
        if not app and not domain:
            raise ValueError(
                "Chỉ ghi tên app.exe hoặc tên miền như example.test, không ghi URL."
            )
    return {"kind": kind, "subject": subject, "note": note}


class RequestClient(LocalClient):
    def send_request(self, payload: dict[str, str]) -> None:
        # Reuse the local bearer token, proxy bypass and redirect rejection from L3.
        request = Request(
            "http://127.0.0.1:47800/request",
            method="POST",
            headers={
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        )
        with self.opener.open(request, timeout=3) as response:
            if (
                response.geturl() != request.full_url
                or not 200 <= response.status < 300
            ):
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


def install_request_ui(root: Misc, last_block: Callable[[], dict | None]) -> None:
    """All Tk changes stay on its UI thread; HTTP runs on a daemon worker."""
    import tkinter as tk

    def open_form(kind: str) -> None:
        popup = tk.Toplevel(root)
        popup.title(
            "Xin thêm giờ" if kind == "more_time" else "Em nghĩ trang này bị chặn nhầm"
        )
        tk.Label(
            popup,
            text="Em chỉ viết lý do ngắn, không ghi mật khẩu hay thông tin riêng tư.",
            wraplength=360,
            padx=16,
            pady=10,
        ).pack()
        tk.Label(popup, text="Tên app.exe hoặc tên miền (không nhập URL)").pack()
        subject = tk.Entry(popup, width=45)
        subject.pack(padx=16)
        if kind == "more_time":
            subject.configure(state="disabled")
        else:
            block = last_block()
            if isinstance(block, dict) and isinstance(block.get("subject"), str):
                # Pre-fill only a valid minimal subject; never copy a full URL.
                try:
                    clean = request_payload("unblock", block["subject"], "Kiểm tra")
                    subject.insert(0, clean["subject"])
                except ValueError:
                    pass
        tk.Label(popup, text="Vì sao em cần? (tối đa 500 ký tự)").pack(pady=8)
        note = tk.Text(popup, width=42, height=4, wrap="word")
        note.pack(padx=16)
        message = tk.StringVar()
        tk.Label(popup, textvariable=message, wraplength=360).pack(padx=16, pady=8)
        pending = False
        results: queue.Queue[SendResult] = queue.Queue(maxsize=1)

        def submit() -> None:
            nonlocal pending
            if pending:
                return
            try:
                payload = request_payload(
                    kind, subject.get(), note.get("1.0", "end-1c")
                )
            except ValueError as error:
                message.set(str(error))
                return
            pending = True
            button.configure(state="disabled")
            message.set("Đang gửi yêu cầu…")

            def worker() -> None:
                results.put(send_child_request(**payload))

            def finish() -> None:
                nonlocal pending
                if not popup.winfo_exists():
                    return
                try:
                    result = results.get_nowait()
                except queue.Empty:
                    popup.after(100, finish)
                    return
                pending = False
                message.set(result.message)
                if not result.ok:
                    button.configure(state="normal")

            threading.Thread(target=worker, daemon=True).start()
            popup.after(100, finish)

        button = tk.Button(popup, text="Gửi yêu cầu", command=submit)
        button.pack(pady=12)

    tk.Button(root, text="Xin thêm giờ", command=lambda: open_form("more_time")).pack(
        pady=6
    )
    tk.Button(
        root,
        text="Em nghĩ trang này bị chặn nhầm",
        command=lambda: open_form("unblock"),
    ).pack(pady=6)

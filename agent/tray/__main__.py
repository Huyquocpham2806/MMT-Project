"""Run the visible OGK tray icon in the child's Windows session."""

from __future__ import annotations

import logging
import os
import queue
import sys
import threading
import time
from collections.abc import Callable
from http.client import HTTPException
from typing import Any, Protocol

from agent.tray.l3 import (
    Countdown,
    LocalClient,
    block_explanation,
    fetch_transparency_report,
    fetch_transparency_text,
    format_remaining_display,
    format_state_badge,
    idle_seconds,
    lock_workstation,
)
from agent.tray.l5 import SendResult, install_request_ui, request_payload, send_child_request

LOGGER = logging.getLogger(__name__)
WELCOME = "Ứng dụng đồng hành OGK đang chạy để hỗ trợ em quản lý thời gian"

_UI_ACTIONS: queue.Queue[str] = queue.Queue()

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
    "warn_bg": "#fef0d6",
    "warn_fg": "#8c4b0e",
    "danger_bg": "#fde6e4",
    "danger_fg": "#9c2b23",
    "muted_bg": "#e8ede7",
}

_TONE_COLORS = {
    "ok": (_THEME["ok_bg"], _THEME["ok_fg"]),
    "warn": (_THEME["warn_bg"], _THEME["warn_fg"]),
    "danger": (_THEME["danger_bg"], _THEME["danger_fg"]),
    "muted": (_THEME["muted_bg"], _THEME["muted"]),
}


class TrayIcon(Protocol):
    visible: bool

    def stop(self) -> None: ...


def show_welcome() -> None:
    """Show a short, friendly notice without blocking the tray event loop."""
    import tkinter as tk

    font_family = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
    root = tk.Tk()
    root.title("OGK · Đồng hành cùng em")
    root.configure(bg=_THEME["bg"])
    root.resizable(False, False)
    tk.Label(
        root,
        text=WELCOME,
        bg=_THEME["bg"],
        fg=_THEME["ink"],
        font=(font_family, 11),
        padx=24,
        pady=20,
        wraplength=320,
    ).pack()
    root.after(5000, root.destroy)
    root.mainloop()


def poll_once(client: LocalClient, idle_fn: Callable[[], float] = idle_seconds) -> dict:
    """Upload real idle seconds to POST /idle, then fetch GET /status."""
    try:
        client.report_idle(idle_fn())
    except (OSError, ValueError, HTTPException):
        LOGGER.warning("[L3][agent] Idle report unavailable")
    return client.status()


def _show_styled_popup(
    root: Any,
    title: str,
    heading: str,
    body_text: str,
    *,
    tone: str = "ok",
    font_family: str = "Segoe UI",
    action_label: str | None = None,
    on_action: Callable[[], None] | None = None,
) -> Any:
    """Open a clean, nonmodal child-friendly dialog matching OGK's palette."""
    import tkinter as tk

    bg_tint, fg_tint = _TONE_COLORS.get(tone, (_THEME["soft"], _THEME["ink"]))
    popup = tk.Toplevel(root)
    popup.title(title)
    popup.configure(bg=_THEME["bg"])
    popup.resizable(False, False)
    popup.attributes("-topmost", True)

    hdr = tk.Frame(popup, bg=bg_tint, padx=20, pady=12)
    hdr.pack(fill="x")
    tk.Label(
        hdr,
        text=heading,
        bg=bg_tint,
        fg=fg_tint,
        font=(font_family, 12, "bold"),
        anchor="w",
    ).pack(fill="x")

    content = tk.Frame(popup, bg=_THEME["bg"], padx=20, pady=16)
    content.pack(fill="both", expand=True)
    tk.Label(
        content,
        text=body_text,
        bg=_THEME["bg"],
        fg=_THEME["ink"],
        font=(font_family, 10),
        wraplength=380,
        justify="left",
        anchor="w",
    ).pack(fill="x", pady=(0, 14))

    btn_bar = tk.Frame(content, bg=_THEME["bg"])
    btn_bar.pack(fill="x")
    if action_label and on_action is not None:

        def _trigger_action() -> None:
            popup.destroy()
            on_action()

        act_btn = tk.Button(
            btn_bar,
            text=action_label,
            command=_trigger_action,
            bg=_THEME["primary"],
            fg="#fffefb",
            activebackground=_THEME["primary_hover"],
            activeforeground="#fffefb",
            font=(font_family, 10, "bold"),
            relief="flat",
            bd=0,
            padx=16,
            pady=8,
            cursor="hand2",
        )
        act_btn.pack(side="left")

    btn = tk.Button(
        btn_bar,
        text="Đã hiểu",
        command=popup.destroy,
        bg=_THEME["soft"] if action_label else _THEME["primary"],
        fg=_THEME["ink"] if action_label else "#fffefb",
        activebackground=_THEME["soft_hover"] if action_label else _THEME["primary_hover"],
        activeforeground=_THEME["ink"] if action_label else "#fffefb",
        font=(font_family, 10, "bold"),
        relief="flat",
        bd=0,
        padx=18,
        pady=8,
        cursor="hand2",
    )
    btn.pack(side="right")
    return popup


def _is_own_process_foreground() -> bool:
    """Kiem tra cua so dang nhan focus tren Windows co thuoc chinh OGK Tray khong.

    Ly do: Dung ``GetForegroundWindow`` + ``GetWindowThreadProcessId`` thay vi
    ``focus_displayof()`` de tranh cuop focus ban phim khi tre dang go tin nhan
    (ke ca luc dung bo go tieng Viet UniKey/EVKey/Telex) tren man hinh khoa.
    """
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import ctypes.wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = ctypes.wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [
            ctypes.wintypes.HWND,
            ctypes.POINTER(ctypes.wintypes.DWORD),
        ]
        user32.GetWindowThreadProcessId.restype = ctypes.wintypes.DWORD

        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return False
        pid = ctypes.wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        return int(pid.value) == os.getpid()
    except OSError:
        return True


class _LockOverlay:
    """Man hinh khoa toan man hinh co nut 'Xin them thoi gian' (giu khoa den khi bo me mo)."""

    def __init__(
        self,
        root: Any,
        *,
        font_family: str,
        on_open_transparency: Callable[[], None],
    ) -> None:
        self._root = root
        self._font = font_family
        self._on_open_transparency = on_open_transparency
        self._win: Any = None
        self._heading_var: Any = None
        self._reason_var: Any = None
        self._author_var: Any = None
        self._status_var: Any = None
        self._status_lbl: Any = None
        self._send_btn: Any = None
        self._note_box: Any = None
        self._pending = False
        self._active = False

    @property
    def is_active(self) -> bool:
        return self._active and self._win is not None and bool(self._win.winfo_exists())

    def show(self, block: dict[str, Any] | None) -> None:
        import tkinter as tk

        reason = str((block or {}).get("reason") or "Đã hết thời gian sử dụng hôm nay")
        set_by = str((block or {}).get("set_by") or "Phụ huynh")
        is_manual = "phụ huynh" in reason.lower() or "khóa máy ngay" in reason.lower()
        heading = "Phụ huynh đã tạm khóa máy" if is_manual else "Đã hết giờ sử dụng máy"

        if self.is_active:
            if self._heading_var.get() != heading:
                self._heading_var.set(heading)
            reason_txt = f"Lý do: {reason}"
            if self._reason_var.get() != reason_txt:
                self._reason_var.set(reason_txt)
            author_txt = f"Ai đặt luật: {set_by}"
            if self._author_var.get() != author_txt:
                self._author_var.set(author_txt)
            # Tuyet doi khong goi lift/focus_force moi nhip poll 0.4s khi man hinh khoa
            # da dang hien, tranh lam do/mat con tro luc tre dang go loi nhan.
            return

        win = tk.Toplevel(self._root)
        win.title("OGK · Hết giờ sử dụng máy")
        win.configure(bg="#19382d")
        win.attributes("-fullscreen", True)
        win.attributes("-topmost", True)
        # Chan nut X, Escape va Alt+F4 khi may dang trong trang thai khoa.
        win.protocol("WM_DELETE_WINDOW", lambda: None)
        win.bind("<Escape>", lambda _e: "break")
        win.bind("<Alt-F4>", lambda _e: "break")

        outer = tk.Frame(win, bg="#19382d")
        outer.place(relx=0.5, rely=0.5, anchor="center")

        card = tk.Frame(
            outer,
            bg=_THEME["surface"],
            highlightbackground="#7aa894",
            highlightthickness=2,
            padx=36,
            pady=30,
        )
        card.pack()

        tk.Label(
            card,
            text="OGK · ĐỒNG HÀNH QUẢN LÝ THỜI GIAN",
            bg=_THEME["danger_bg"],
            fg=_THEME["danger_fg"],
            font=(self._font, 9, "bold"),
            padx=12,
            pady=4,
        ).pack(anchor="w")

        self._heading_var = tk.StringVar(value=heading)
        tk.Label(
            card,
            textvariable=self._heading_var,
            bg=_THEME["surface"],
            fg=_THEME["ink"],
            font=(self._font, 22, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(14, 6))

        tk.Label(
            card,
            text=(
                "Máy sẽ tiếp tục giữ màn hình khóa cho đến khi Bố/Mẹ bấm Mở khóa "
                "hoặc đồng ý cộng thêm thời gian."
            ),
            bg=_THEME["surface"],
            fg=_THEME["muted"],
            font=(self._font, 10),
            wraplength=500,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 14))

        info_box = tk.Frame(
            card,
            bg=_THEME["warn_bg"],
            highlightbackground="#e2c28b",
            highlightthickness=1,
            padx=16,
            pady=12,
        )
        info_box.pack(fill="x", pady=(0, 18))
        self._reason_var = tk.StringVar(value=f"Lý do: {reason}")
        self._author_var = tk.StringVar(value=f"Ai đặt luật: {set_by}")
        tk.Label(
            info_box,
            textvariable=self._reason_var,
            bg=_THEME["warn_bg"],
            fg=_THEME["ink"],
            font=(self._font, 11, "bold"),
            wraplength=470,
            justify="left",
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            info_box,
            textvariable=self._author_var,
            bg=_THEME["warn_bg"],
            fg=_THEME["warn_fg"],
            font=(self._font, 10, "bold"),
            anchor="w",
        ).pack(fill="x", pady=(4, 0))

        # Khu vuc xin them thoi gian ngay tren man hinh khoa.
        req_box = tk.Frame(
            card,
            bg=_THEME["bg"],
            highlightbackground=_THEME["line"],
            highlightthickness=1,
            padx=18,
            pady=16,
        )
        req_box.pack(fill="x", pady=(0, 14))
        tk.Label(
            req_box,
            text="Cần thêm thời gian để học bài? Em gửi lời nhắn cho Bố/Mẹ ngay tại đây:",
            bg=_THEME["bg"],
            fg=_THEME["ink"],
            font=(self._font, 10, "bold"),
            wraplength=470,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(0, 8))

        chips = tk.Frame(req_box, bg=_THEME["bg"])
        chips.pack(fill="x", pady=(0, 8))
        note_box = tk.Text(
            req_box,
            width=54,
            height=3,
            wrap="word",
            font=(self._font, 10),
            bg=_THEME["surface"],
            fg=_THEME["ink"],
            relief="solid",
            bd=1,
            padx=8,
            pady=6,
        )

        def _pick(text_val: str) -> None:
            note_box.delete("1.0", "end")
            note_box.insert("1.0", text_val)
            note_box.focus_set()

        for preset in (
            "Em đang làm bài tập, xin thêm 15 phút ạ",
            "Em cần thêm giờ học trực tuyến",
            "Em sắp hoàn thành bài rồi ạ",
        ):
            tk.Button(
                chips,
                text=preset,
                command=lambda t=preset: _pick(t),
                bg=_THEME["soft"],
                fg=_THEME["ink"],
                activebackground=_THEME["soft_hover"],
                font=(self._font, 9),
                relief="flat",
                bd=0,
                padx=10,
                pady=4,
                cursor="hand2",
                anchor="w",
            ).pack(fill="x", pady=2)

        note_box.pack(fill="x", pady=(2, 10))
        self._note_box = note_box

        self._status_var = tk.StringVar(value="")
        self._status_lbl = tk.Label(
            req_box,
            textvariable=self._status_var,
            bg=_THEME["bg"],
            fg=_THEME["muted"],
            font=(self._font, 9, "bold"),
            wraplength=470,
            justify="left",
            anchor="w",
            padx=8,
            pady=4,
        )
        self._status_lbl.pack(fill="x", pady=(0, 8))

        self._send_btn = tk.Button(
            req_box,
            text="Gửi yêu cầu xin thêm thời gian",
            command=self._submit_request,
            bg=_THEME["primary"],
            fg="#fffefb",
            activebackground=_THEME["primary_hover"],
            activeforeground="#fffefb",
            font=(self._font, 11, "bold"),
            relief="flat",
            bd=0,
            pady=11,
            cursor="hand2",
        )
        self._send_btn.pack(fill="x")

        tk.Button(
            card,
            text="Ứng dụng này ghi nhận gì về em?",
            command=self._on_open_transparency,
            bg=_THEME["surface"],
            fg=_THEME["primary"],
            activebackground=_THEME["soft"],
            font=(self._font, 9),
            relief="flat",
            bd=0,
            cursor="hand2",
        ).pack(anchor="e")

        self._win = win
        self._active = True
        self._pending = False

        def _initial_focus() -> None:
            if not self.is_active:
                return
            try:
                win.lift()
                win.focus_force()
                note_box.focus_set()
            except Exception:  # noqa: BLE001
                LOGGER.debug("[L3][agent] Initial lock overlay focus skipped")

        win.after(150, _initial_focus)
        win.after(2000, self._schedule_keep_top)

    def _submit_request(self) -> None:
        if self._pending or not self.is_active:
            return
        raw_note = self._note_box.get("1.0", "end-1c")
        try:
            payload = request_payload("more_time", "", raw_note)
        except ValueError as err:
            self._status_lbl.configure(bg=_THEME["danger_bg"], fg=_THEME["danger_fg"])
            self._status_var.set(str(err))
            return

        self._pending = True
        self._send_btn.configure(state="disabled")
        self._status_lbl.configure(bg=_THEME["soft"], fg=_THEME["ink"])
        self._status_var.set("Đang gửi yêu cầu xin thêm thời gian tới Bố/Mẹ…")
        q: queue.Queue[SendResult] = queue.Queue(maxsize=1)

        def worker() -> None:
            q.put(send_child_request(**payload))

        def done() -> None:
            if not self.is_active:
                self._pending = False
                return
            try:
                res = q.get_nowait()
            except queue.Empty:
                self._win.after(100, done)
                return
            self._pending = False
            if res.ok:
                self._status_lbl.configure(bg=_THEME["ok_bg"], fg=_THEME["ok_fg"])
                self._status_var.set(
                    "Đã gửi yêu cầu tới Bố/Mẹ! Khi Bố/Mẹ bấm Đồng ý hoặc Mở khóa, "
                    "màn hình sẽ tự mở lại."
                )
            else:
                self._status_lbl.configure(bg=_THEME["danger_bg"], fg=_THEME["danger_fg"])
                self._status_var.set(res.message)
                self._send_btn.configure(state="normal")

        threading.Thread(target=worker, daemon=True).start()
        self._win.after(100, done)

    def _enforce_topmost(self) -> None:
        if not self.is_active:
            return
        # Neu cua so dang nhan focus da thuoc chinh OGK Tray (tre dang go trong o loi nhan
        # hoac dang xem cua so minh bach), KHONG can thiep de ban phim & bo go tieng Viet muot 100%.
        if _is_own_process_foreground():
            return
        try:
            self._win.attributes("-topmost", True)
            self._win.lift()
            self._win.focus_force()
        except Exception:  # noqa: BLE001
            LOGGER.debug("[L3][agent] Lock overlay lift skipped")

    def _schedule_keep_top(self) -> None:
        if not self.is_active:
            return
        self._enforce_topmost()
        self._win.after(2000, self._schedule_keep_top)

    def hide(self) -> None:
        self._active = False
        self._pending = False
        if self._win is not None:
            try:
                if self._win.winfo_exists():
                    self._win.destroy()
            except Exception:  # noqa: BLE001
                LOGGER.debug("[L3][agent] Lock overlay destroy skipped")
            self._win = None


def show_session(icon: TrayIcon) -> None:
    """Keep Tk on one thread; HTTP polling never blocks its event loop."""
    import tkinter as tk

    font_family = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
    root = tk.Tk()
    root.title("OGK · Đồng hành cùng em")
    root.configure(bg=_THEME["bg"])
    root.geometry("440x590")
    root.minsize(400, 540)
    root.protocol("WM_DELETE_WINDOW", root.withdraw)

    # 1. Header bar
    header = tk.Frame(root, bg=_THEME["primary"], padx=20, pady=16)
    header.pack(fill="x")
    hdr_top = tk.Frame(header, bg=_THEME["primary"])
    hdr_top.pack(fill="x")
    tk.Label(
        hdr_top,
        text="OGK · Đồng hành cùng em",
        bg=_THEME["primary"],
        fg="#fffefb",
        font=(font_family, 14, "bold"),
        anchor="w",
    ).pack(side="left")

    badge_text = tk.StringVar(value="Đang kết nối…")
    badge_label = tk.Label(
        hdr_top,
        textvariable=badge_text,
        bg=_THEME["muted_bg"],
        fg=_THEME["muted"],
        font=(font_family, 9, "bold"),
        padx=10,
        pady=3,
    )
    badge_label.pack(side="right")

    tk.Label(
        header,
        text="Minh bạch thời gian, cùng bố mẹ đặt giới hạn an toàn",
        bg=_THEME["primary"],
        fg="#dcece2",
        font=(font_family, 9),
        anchor="w",
    ).pack(fill="x", pady=(4, 0))

    main = tk.Frame(root, bg=_THEME["bg"], padx=18, pady=16)
    main.pack(fill="both", expand=True)

    # 2. Main remaining-time card
    time_card = tk.Frame(
        main,
        bg=_THEME["surface"],
        highlightbackground=_THEME["line"],
        highlightthickness=1,
        padx=18,
        pady=16,
    )
    time_card.pack(fill="x", pady=(0, 12))

    tk.Label(
        time_card,
        text="THỜI GIAN CÒN LẠI HÔM NAY",
        bg=_THEME["surface"],
        fg=_THEME["muted"],
        font=(font_family, 8, "bold"),
        anchor="w",
    ).pack(fill="x")

    hero_text = tk.StringVar(value="Đang kết nối…")
    hero_label = tk.Label(
        time_card,
        textvariable=hero_text,
        bg=_THEME["surface"],
        fg=_THEME["primary"],
        font=(font_family, 24, "bold"),
        anchor="w",
    )
    hero_label.pack(fill="x", pady=(4, 4))

    sub_text = tk.StringVar(value="Đang đồng bộ với dịch vụ OGK trên máy…")
    tk.Label(
        time_card,
        textvariable=sub_text,
        bg=_THEME["surface"],
        fg=_THEME["muted"],
        font=(font_family, 9),
        anchor="w",
        wraplength=360,
        justify="left",
    ).pack(fill="x", pady=(0, 10))

    bar_canvas = tk.Canvas(time_card, height=10, bg=_THEME["soft"], highlightthickness=0, bd=0)
    bar_canvas.pack(fill="x", pady=(0, 8))
    bar_fill = bar_canvas.create_rectangle(0, 0, 0, 10, fill=_THEME["primary"], width=0)

    meta_text = tk.StringVar(value="Đã dùng hôm nay: -- phút · Bị chặn: 0 lần")
    tk.Label(
        time_card,
        textvariable=meta_text,
        bg=_THEME["surface"],
        fg=_THEME["muted"],
        font=(font_family, 9),
        anchor="w",
    ).pack(fill="x")

    # 3. Notice / Last block card
    notice_card = tk.Frame(
        main,
        bg=_THEME["soft"],
        highlightbackground=_THEME["line"],
        highlightthickness=1,
        padx=14,
        pady=12,
    )
    notice_card.pack(fill="x", pady=(0, 14))
    notice_title_var = tk.StringVar(value="Ứng dụng luôn minh bạch với em")
    notice_title = tk.Label(
        notice_card,
        textvariable=notice_title_var,
        bg=_THEME["soft"],
        fg=_THEME["ok_fg"],
        font=(font_family, 10, "bold"),
        anchor="w",
    )
    notice_title.pack(fill="x")
    notice_body_var = tk.StringVar(
        value="Biểu tượng OGK luôn hiện. Em và bố mẹ xem cùng một báo cáo và nhật ký đổi luật."
    )
    notice_body = tk.Label(
        notice_card,
        textvariable=notice_body_var,
        bg=_THEME["soft"],
        fg=_THEME["ink"],
        font=(font_family, 9),
        wraplength=368,
        justify="left",
        anchor="w",
    )
    notice_body.pack(fill="x", pady=(4, 0))

    # 4. Action buttons
    actions_frame = tk.Frame(main, bg=_THEME["bg"])
    actions_frame.pack(fill="x", pady=(0, 8))

    countdown = Countdown()
    results: queue.Queue[dict | None] = queue.Queue(maxsize=1)
    summary_queue: queue.Queue[dict | None] = queue.Queue(maxsize=1)
    stopped = threading.Event()
    last_block: dict | None = None
    transparency_busy = False

    open_request_form = install_request_ui(root, lambda: last_block, parent_frame=actions_frame)

    quick_unblock_btn = tk.Button(
        notice_card,
        text="Xin bố mẹ mở chặn mục này",
        command=lambda: open_request_form(
            "unblock",
            str(last_block.get("subject")) if isinstance(last_block, dict) else None,
        ),
        bg=_THEME["primary"],
        fg="#fffefb",
        activebackground=_THEME["primary_hover"],
        activeforeground="#fffefb",
        font=(font_family, 9, "bold"),
        relief="flat",
        bd=0,
        padx=12,
        pady=6,
        cursor="hand2",
    )

    def open_transparency() -> None:
        nonlocal transparency_busy
        if transparency_busy:
            return
        transparency_busy = True
        info_results: queue.Queue[str] = queue.Queue(maxsize=1)

        def worker() -> None:
            info_results.put(fetch_transparency_text())

        def present() -> None:
            nonlocal transparency_busy
            if not root.winfo_exists():
                transparency_busy = False
                return
            try:
                content = info_results.get_nowait()
            except queue.Empty:
                root.after(100, present)
                return
            transparency_busy = False
            _show_styled_popup(
                root,
                "OGK · Ứng dụng này ghi nhận gì?",
                "OGK ghi nhận gì về em?",
                content,
                tone="ok",
                font_family=font_family,
            )

        threading.Thread(target=worker, daemon=True).start()
        root.after(100, present)

    info_btn = tk.Button(
        actions_frame,
        text="Ứng dụng này ghi nhận gì về em?",
        command=open_transparency,
        bg=_THEME["surface"],
        fg=_THEME["ink"],
        activebackground=_THEME["soft"],
        activeforeground=_THEME["ink"],
        font=(font_family, 10),
        relief="solid",
        bd=1,
        pady=9,
        cursor="hand2",
    )
    info_btn.pack(fill="x")

    lock_overlay = _LockOverlay(
        root,
        font_family=font_family,
        on_open_transparency=open_transparency,
    )

    tk.Label(
        main,
        text="Bấm dấu X để thu gọn xuống khay hệ thống · Nhấp biểu tượng OGK ở góc màn hình để mở lại.",
        bg=_THEME["bg"],
        fg=_THEME["muted"],
        font=(font_family, 8),
        wraplength=390,
        justify="center",
    ).pack(side="bottom", pady=(8, 0))

    def update_progress(used_sec: float | None, rem_min: float | None, state: str | None) -> None:
        width = max(bar_canvas.winfo_width(), 340)
        if state == "locked":
            ratio = 1.0
            color = _THEME["danger_fg"]
        elif used_sec is not None and rem_min is not None:
            total_sec = max(used_sec + max(rem_min, 0.0) * 60.0, 1.0)
            ratio = min(max(used_sec / total_sec, 0.0), 1.0)
            color = _THEME["warn_fg"] if rem_min <= 10 else _THEME["primary"]
        else:
            ratio = 0.0
            color = _THEME["primary"]
        bar_canvas.coords(bar_fill, 0, 0, int(width * ratio), 10)
        bar_canvas.itemconfigure(bar_fill, fill=color)

    def set_notice_style(tone: str, title: str, body: str) -> None:
        bg_tint, fg_tint = _TONE_COLORS.get(tone, (_THEME["soft"], _THEME["ink"]))
        notice_card.configure(bg=bg_tint)
        notice_title.configure(bg=bg_tint, fg=fg_tint)
        notice_body.configure(bg=bg_tint, fg=_THEME["ink"])
        notice_title_var.set(title)
        notice_body_var.set(body)

    def poll() -> None:
        last_summary_at = 0.0
        try:
            client = LocalClient(os.environ.get("OGK_LOCAL_TOKEN", ""))
            while not stopped.is_set():
                try:
                    status = poll_once(client)
                    try:
                        results.get_nowait()
                    except queue.Empty:
                        pass
                    results.put(status)
                    now_m = time.monotonic()
                    if (now_m - last_summary_at) >= 1.5:
                        last_summary_at = now_m
                        rep = fetch_transparency_report(client)
                        if rep is not None:
                            try:
                                summary_queue.get_nowait()
                            except queue.Empty:
                                pass
                            summary_queue.put(rep)
                # L3 polling boundary: avoid logging tokens or child data.
                except Exception:  # noqa: BLE001
                    try:
                        results.get_nowait()
                    except queue.Empty:
                        pass
                    results.put(None)
                stopped.wait(0.4)
        except ValueError:
            results.put(None)

    latest_used_sec: float | None = None
    last_block_seq = 0
    active_block_popup: Any = None

    def tick() -> None:
        nonlocal last_block, latest_used_sec, last_block_seq, active_block_popup
        if not icon.visible:
            LOGGER.error("[L3][agent] Tray invisible; stopping UI")
            stopped.set()
            icon.stop()
            root.destroy()
            return

        # Handle tray menu actions safely on Tk thread.
        try:
            while True:
                action = _UI_ACTIONS.get_nowait()
                if action == "show":
                    root.deiconify()
                    root.lift()
                    root.focus_force()
                elif action == "hide":
                    root.withdraw()
                elif action == "transparency":
                    root.deiconify()
                    root.lift()
                    open_transparency()
        except queue.Empty:
            pass

        try:
            rep = summary_queue.get_nowait()
            if isinstance(rep, dict) and isinstance(rep.get("today_summary"), dict):
                summary = rep["today_summary"]
                used = summary.get("used_sec_today")
                blocked_cnt = summary.get("blocked_count", 0)
                ver = summary.get("policy_version", 0)
                author = str(summary.get("set_by") or "Phụ huynh")
                if isinstance(used, (int, float)) and used >= 0:
                    latest_used_sec = float(used)
                    meta_text.set(
                        f"Đã dùng: {used / 60:.1f} phút · Bị chặn: {blocked_cnt} lần · Luật v{ver} ({author})"
                    )
        except queue.Empty:
            pass

        try:
            status = results.get_nowait()
        except queue.Empty:
            root.after(100, tick)
            return
        try:
            if status is None:
                countdown.deadline = None
                raise ValueError("Không kết nối được Service")
            state_val = status.get("state")
            badge_str, badge_tone = format_state_badge(state_val)
            b_bg, b_fg = _TONE_COLORS.get(badge_tone, (_THEME["muted_bg"], _THEME["muted"]))
            badge_text.set(f"● {badge_str}")
            badge_label.configure(bg=b_bg, fg=b_fg)

            block = status.get("last_block")
            try:
                explanation = block_explanation(block) if block else ""
                if status.get("remaining_min") == 0 and not explanation:
                    raise ValueError("Thiếu lý do/người đặt luật khóa máy")
            except ValueError:
                countdown.deadline = None
                hero_text.set("Cần kiểm tra luật")
                hero_label.configure(fg=_THEME["warn_fg"])
                sub_text.set("Chưa có đủ lý do và người đặt luật. Hãy nhờ bố mẹ kiểm tra OGK.")
                root.after(100, tick)
                return

            label, notices, should_lock = countdown.update(status)
            rem_min = float(status.get("remaining_min", 0))
            if state_val == "locked":
                if not lock_overlay.is_active:
                    hero_text.set("Đang tạm khóa")
                    hero_label.configure(fg=_THEME["danger_fg"])
                    sub_text.set("Nhờ bố mẹ bấm Mở khóa hoặc +15 phút trên trang quản lý.")
                    if active_block_popup is not None:
                        try:
                            if active_block_popup.winfo_exists():
                                active_block_popup.destroy()
                        except Exception:  # noqa: BLE001
                            LOGGER.debug("[L3][agent] Close block popup before lock skipped")
                        active_block_popup = None
                if status.get("lock_mode", "overlay") != "os":
                    lock_overlay.show(block)
                    root.after(100, tick)
                    return
            else:
                if lock_overlay.is_active:
                    lock_overlay.hide()
                    root.deiconify()
                    root.lift()
                    _show_styled_popup(
                        root,
                        "OGK · Đã mở khóa",
                        "Máy đã được mở khóa lại!",
                        "Bố/Mẹ đã mở khóa hoặc cộng thêm thời gian cho em. Chúc em học tập vui vẻ nhé!",
                        tone="ok",
                        font_family=font_family,
                    )
                if rem_min == 0:
                    hero_text.set(label)
                    hero_label.configure(fg=_THEME["warn_fg"])
                    sub_text.set("Hãy lưu bài làm của em ngay nhé!")
                else:
                    hero_text.set(format_remaining_display(rem_min, state_val))
                    hero_label.configure(
                        fg=_THEME["warn_fg"] if rem_min <= 10 else _THEME["primary"]
                    )
                    sub_text.set(
                        "OGK chỉ đếm giờ khi em đang sử dụng máy (nghỉ quá 5 phút sẽ tạm dừng)."
                    )

            update_progress(latest_used_sec, rem_min, state_val)

            for notice in notices:
                # Nonmodal windows keep the grace timer running while a notice is open.
                _show_styled_popup(
                    root,
                    "OGK · Nhắc em lưu bài",
                    "Sắp hết thời gian dùng máy",
                    notice,
                    tone="warn",
                    font_family=font_family,
                )
                LOGGER.info("[L3][agent] Quota warning displayed")

            if block and explanation:
                card_tone = "danger" if state_val == "locked" else "warn"
                card_heading = (
                    "Máy đang tạm khóa" if state_val == "locked" else "Thông báo chặn gần nhất"
                )
                set_notice_style(card_tone, card_heading, explanation)
                subj_val = str(block.get("subject") or "").strip().lower()
                if state_val != "locked" and subj_val and subj_val != "screen_time":
                    quick_unblock_btn.pack(anchor="w", pady=(8, 0))
                else:
                    quick_unblock_btn.pack_forget()
            else:
                set_notice_style(
                    "ok",
                    "Ứng dụng luôn minh bạch với em",
                    "Biểu tượng OGK luôn hiện. Em và bố mẹ xem cùng một báo cáo và nhật ký đổi luật.",
                )
                quick_unblock_btn.pack_forget()

            raw_seq = status.get("block_seq", 0)
            block_seq = (
                int(raw_seq) if isinstance(raw_seq, int) and not isinstance(raw_seq, bool) else 0
            )
            is_new_block = bool(
                block and (block != last_block or (block_seq > 0 and block_seq > last_block_seq))
            )
            if is_new_block and not lock_overlay.is_active:
                subj_for_req = str(block.get("subject") or "").strip().lower()
                can_ask_unblock = bool(subj_for_req and subj_for_req != "screen_time")
                if active_block_popup is not None:
                    try:
                        if active_block_popup.winfo_exists():
                            active_block_popup.destroy()
                    except Exception:  # noqa: BLE001
                        LOGGER.debug("[L3][agent] Previous block popup close skipped")
                active_block_popup = _show_styled_popup(
                    root,
                    "OGK · Vì sao bị chặn?",
                    "Đã chặn theo luật gia đình",
                    explanation,
                    tone="danger" if state_val == "locked" else "warn",
                    font_family=font_family,
                    action_label="Xin bố mẹ mở chặn mục này" if can_ask_unblock else None,
                    on_action=(
                        (lambda s=subj_for_req: open_request_form("unblock", s))
                        if can_ask_unblock
                        else None
                    ),
                )
                LOGGER.info("[L3][agent] Block explanation displayed")
            last_block = block
            last_block_seq = max(last_block_seq, block_seq)
            if should_lock:
                if status.get("lock_mode", "overlay") == "os":
                    lock_workstation()
                else:
                    lock_overlay.show(block)
                countdown.locked = True
                LOGGER.info("[L3][agent] User session lock requested")
        except Exception:  # noqa: BLE001 - L3 UI boundary keeps the child informed
            badge_text.set("● Mất kết nối")
            badge_label.configure(bg=_THEME["danger_bg"], fg=_THEME["danger_fg"])
            hero_text.set("Chưa kết nối")
            hero_label.configure(fg=_THEME["danger_fg"])
            sub_text.set("Chưa đọc được trạng thái OGK. Hãy nhờ bố mẹ kiểm tra dịch vụ OGK.")
            LOGGER.warning("[L3][agent] Status/lock unavailable")
        root.after(100, tick)

    threading.Thread(target=poll, daemon=True).start()
    root.after(100, tick)
    try:
        root.mainloop()
    finally:
        stopped.set()


def on_ready(icon: TrayIcon) -> None:
    """Show the notice only after the tray icon is visibly running."""
    if not icon.visible:
        LOGGER.error("[L0][agent] Tray icon not visible; stopping")
        icon.stop()
        return
    LOGGER.info("[L0][agent] Tray icon visible")

    def session() -> None:
        try:
            show_session(icon)
        except Exception:  # noqa: BLE001 - stop tray if any session UI component fails
            LOGGER.error("[L3][agent] Session UI failed; stopping tray")
        finally:
            icon.stop()

    threading.Thread(target=session, daemon=True).start()


def _acquire_single_instance_lock() -> Any:
    """Dam bao chi co duy nhat 1 cua so OGK Tray chay cung luc tren Windows.

    Dung Windows Named Mutex ``Local\\OGK_Tray_SingleInstance_Mutex``: neu da co
    phien ban OGK Tray khac dang chay (ERROR_ALREADY_EXISTS = 183), dong handle va
    tra ve ``None`` de tien trinh thu hai thoat em ai, tranh mo 2-3 cua so chong nhau.
    """
    if sys.platform != "win32":
        return True
    try:
        import ctypes
        import ctypes.wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateMutexW.argtypes = [
            ctypes.c_void_p,
            ctypes.wintypes.BOOL,
            ctypes.wintypes.LPCWSTR,
        ]
        kernel32.CreateMutexW.restype = ctypes.wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
        kernel32.CloseHandle.restype = ctypes.wintypes.BOOL

        handle = kernel32.CreateMutexW(None, False, "Local\\OGK_Tray_SingleInstance_Mutex")
        if not handle:
            return True
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            kernel32.CloseHandle(handle)
            return None
        return (kernel32, handle)
    except OSError:
        return True


def _release_single_instance_lock(lock_handle: Any) -> None:
    if isinstance(lock_handle, tuple) and len(lock_handle) == 2:
        kernel32, handle = lock_handle
        try:
            kernel32.CloseHandle(handle)
        except OSError:
            pass


def run() -> None:
    """Start the visible icon; stop the agent UI if the icon cannot appear."""
    lock_handle = _acquire_single_instance_lock()
    if lock_handle is None:
        LOGGER.info("[L0][agent] Another OGK Tray instance is already running; skipping duplicate")
        return

    import tkinter  # noqa: F401 - fail before starting if the notice cannot be shown

    import pystray
    from PIL import Image, ImageDraw

    icon_image = Image.new("RGB", (64, 64), "#27644d")
    draw = ImageDraw.Draw(icon_image)
    draw.ellipse((10, 10, 54, 54), fill="#fffefb")
    draw.ellipse((22, 22, 42, 42), fill="#27644d")

    menu = pystray.Menu(
        pystray.MenuItem(
            "Mở cửa sổ OGK",
            lambda _icon, _item: _UI_ACTIONS.put("show"),
            default=True,
        ),
        pystray.MenuItem(
            "OGK ghi nhận gì về em?",
            lambda _icon, _item: _UI_ACTIONS.put("transparency"),
        ),
        pystray.MenuItem(
            "Thu gọn xuống khay",
            lambda _icon, _item: _UI_ACTIONS.put("hide"),
        ),
    )

    icon = pystray.Icon("OGK", icon_image, "OGK · Công cụ đồng hành", menu=menu)
    try:

        def setup(visible_icon: TrayIcon) -> None:
            visible_icon.visible = True
            on_ready(visible_icon)

        icon.run(setup=setup)
    except Exception:
        LOGGER.exception("[L0][agent] Tray icon failed; stopping")
        raise
    finally:
        _release_single_instance_lock(lock_handle)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    run()

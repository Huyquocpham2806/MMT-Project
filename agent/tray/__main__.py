"""Run the visible OGK tray icon in the child's Windows session."""

from __future__ import annotations

import logging
import os
import queue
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
from agent.tray.l5 import install_request_ui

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
) -> None:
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

    btn = tk.Button(
        content,
        text="Đã hiểu",
        command=popup.destroy,
        bg=_THEME["primary"],
        fg="#fffefb",
        activebackground=_THEME["primary_hover"],
        activeforeground="#fffefb",
        font=(font_family, 10, "bold"),
        relief="flat",
        bd=0,
        padx=20,
        pady=8,
        cursor="hand2",
    )
    btn.pack(anchor="e")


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

    install_request_ui(root, lambda: last_block, parent_frame=actions_frame)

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
                    if (now_m - last_summary_at) >= 5.0:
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
                stopped.wait(1)
        except ValueError:
            results.put(None)

    latest_used_sec: float | None = None

    def tick() -> None:
        nonlocal last_block, latest_used_sec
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
                hero_text.set("Đang tạm khóa")
                hero_label.configure(fg=_THEME["danger_fg"])
                sub_text.set("Nhờ bố mẹ bấm Mở khóa hoặc +15 phút trên trang quản lý.")
            elif rem_min == 0:
                hero_text.set(label)
                hero_label.configure(fg=_THEME["warn_fg"])
                sub_text.set("Hãy lưu bài làm của em ngay nhé!")
            else:
                hero_text.set(format_remaining_display(rem_min, state_val))
                hero_label.configure(fg=_THEME["warn_fg"] if rem_min <= 10 else _THEME["primary"])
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
            else:
                set_notice_style(
                    "ok",
                    "Ứng dụng luôn minh bạch với em",
                    "Biểu tượng OGK luôn hiện. Em và bố mẹ xem cùng một báo cáo và nhật ký đổi luật.",
                )

            if block and block != last_block:
                _show_styled_popup(
                    root,
                    "OGK · Vì sao bị chặn?",
                    "Đã chặn theo luật gia đình",
                    explanation,
                    tone="danger" if state_val == "locked" else "warn",
                    font_family=font_family,
                )
                LOGGER.info("[L3][agent] Block explanation displayed")
            last_block = block
            if should_lock:
                lock_workstation()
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


def run() -> None:
    """Start the visible icon; stop the agent UI if the icon cannot appear."""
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


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    run()

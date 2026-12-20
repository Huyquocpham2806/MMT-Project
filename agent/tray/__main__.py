"""Run the visible OGK tray icon in the child's Windows session."""

from __future__ import annotations

import logging
import os
import queue
import threading
from collections.abc import Callable
from http.client import HTTPException
from typing import Protocol

from agent.tray.l3 import (
    Countdown,
    LocalClient,
    block_explanation,
    fetch_transparency_text,
    idle_seconds,
    lock_workstation,
)
from agent.tray.l5 import install_request_ui

LOGGER = logging.getLogger(__name__)
WELCOME = "Ứng dụng đồng hành OGK đang chạy để hỗ trợ em quản lý thời gian"


class TrayIcon(Protocol):
    visible: bool

    def stop(self) -> None: ...


def show_welcome() -> None:
    """Show a short, friendly notice without blocking the tray event loop."""
    import tkinter as tk

    root = tk.Tk()
    root.title("OGK")
    root.resizable(False, False)
    tk.Label(root, text=WELCOME, padx=20, pady=20, wraplength=300).pack()
    root.after(5000, root.destroy)
    root.mainloop()


def poll_once(client: LocalClient, idle_fn: Callable[[], float] = idle_seconds) -> dict:
    """Upload real idle seconds to POST /idle, then fetch GET /status."""
    try:
        client.report_idle(idle_fn())
    except (OSError, ValueError, HTTPException):
        LOGGER.warning("[L3][agent] Idle report unavailable")
    return client.status()


def show_session(icon: TrayIcon) -> None:
    """Keep Tk on one thread; HTTP polling never blocks its event loop."""
    import tkinter as tk
    from tkinter import messagebox

    root = tk.Tk()
    root.title("OGK · Đồng hành cùng em")
    root.protocol("WM_DELETE_WINDOW", root.iconify)
    tk.Label(root, text=WELCOME, wraplength=360, padx=20, pady=12).pack()
    text = tk.StringVar(value="Đang kết nối dịch vụ OGK…")
    tk.Label(root, textvariable=text, wraplength=360, padx=20, pady=12).pack()
    transparency_busy = False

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
            messagebox.showinfo("OGK ghi nhận gì?", content, parent=root)

        threading.Thread(target=worker, daemon=True).start()
        root.after(100, present)

    tk.Button(
        root,
        text="Ứng dụng này ghi nhận gì về em",
        command=open_transparency,
    ).pack(pady=12)
    countdown = Countdown()
    results: queue.Queue = queue.Queue(maxsize=1)
    stopped = threading.Event()
    last_block = None
    install_request_ui(root, lambda: last_block)

    def poll() -> None:
        try:
            client = LocalClient(os.environ.get("OGK_LOCAL_TOKEN", ""))
            while not stopped.is_set():
                try:
                    status = poll_once(client)
                    results.put(status)
                # L3 polling boundary: avoid logging tokens or child data.
                except Exception:  # noqa: BLE001
                    results.put(None)
                stopped.wait(1)
        except ValueError:
            results.put(None)

    def tick() -> None:
        nonlocal last_block
        if not icon.visible:
            LOGGER.error("[L3][agent] Tray invisible; stopping UI")
            stopped.set()
            icon.stop()
            root.destroy()
            return
        try:
            status = results.get_nowait()
        except queue.Empty:
            root.after(100, tick)
            return
        try:
            if status is None:
                countdown.deadline = None
                raise ValueError("Không kết nối được Service")
            block = status.get("last_block")
            try:
                explanation = block_explanation(block) if block else ""
                if status.get("remaining_min") == 0 and not explanation:
                    raise ValueError("Thiếu lý do/người đặt luật khóa máy")
            except ValueError:
                countdown.deadline = None
                text.set(
                    "Chưa có đủ lý do và người đặt luật. Hãy nhờ bố mẹ kiểm tra OGK."
                )
                root.after(100, tick)
                return
            label, notices, should_lock = countdown.update(status)
            text.set(label)
            for notice in notices:
                # Nonmodal windows keep the grace timer running while a notice is open.
                popup = tk.Toplevel(root)
                popup.title("OGK · Nhắc em lưu bài")
                tk.Label(popup, text=notice, wraplength=340, padx=20, pady=20).pack()
                LOGGER.info("[L3][agent] Quota warning displayed")
            if block and block != last_block:
                popup = tk.Toplevel(root)
                popup.title("OGK · Vì sao bị chặn?")
                tk.Label(
                    popup, text=explanation, wraplength=340, padx=20, pady=20
                ).pack()
                LOGGER.info("[L3][agent] Block explanation displayed")
            last_block = block
            if should_lock:
                lock_workstation()
                countdown.locked = True
                LOGGER.info("[L3][agent] User session lock requested")
        except Exception:  # noqa: BLE001 - L3 UI boundary keeps the child informed
            text.set("Chưa đọc được trạng thái OGK. Hãy nhờ bố mẹ kiểm tra kết nối.")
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

    icon_image = Image.new("RGB", (64, 64), "#126d62")
    draw = ImageDraw.Draw(icon_image)
    draw.ellipse((12, 12, 52, 52), fill="white")
    draw.ellipse((24, 24, 40, 40), fill="#126d62")

    icon = pystray.Icon("OGK", icon_image, "OGK · Công cụ đồng hành")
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

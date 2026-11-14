"""Run the visible OGK tray icon in the child's Windows session."""

from __future__ import annotations

import logging
import threading
from typing import Protocol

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


def on_ready(icon: TrayIcon) -> None:
    """Show the notice only after the tray icon is visibly running."""
    if not icon.visible:
        LOGGER.error("[L0][agent] Tray icon not visible; stopping")
        icon.stop()
        return
    LOGGER.info("[L0][agent] Tray icon visible")
    threading.Thread(target=show_welcome, daemon=True).start()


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
        icon.run(setup=on_ready)
    except Exception:
        LOGGER.exception("[L0][agent] Tray icon failed; stopping")
        raise


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    run()

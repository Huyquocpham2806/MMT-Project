"""Checks the tray's visibility gate without opening a GUI during tests."""

from unittest.mock import Mock, patch

from agent.tray.__main__ import on_ready, run


def test_invisible_tray_stops_without_showing_notice() -> None:
    icon = Mock(visible=False)
    with patch("agent.tray.__main__.threading.Thread") as thread:
        on_ready(icon)
    icon.stop.assert_called_once_with()
    thread.assert_not_called()


def test_visible_tray_shows_notice() -> None:
    icon = Mock(visible=True)
    with patch("agent.tray.__main__.threading.Thread") as thread:
        on_ready(icon)
    icon.stop.assert_not_called()
    thread.return_value.start.assert_called_once_with()


def test_run_skips_duplicate_window_when_single_instance_lock_busy() -> None:
    with patch("agent.tray.__main__._acquire_single_instance_lock", return_value=None):
        run()


def test_lock_overlay_does_not_steal_focus_while_own_process_is_foreground() -> None:
    from agent.tray.__main__ import _LockOverlay

    overlay = _LockOverlay(Mock(), font_family="Segoe UI", on_open_transparency=lambda: None)
    win = Mock()
    win.winfo_exists.return_value = True
    overlay._win = win
    overlay._active = True
    overlay._heading_var = Mock()
    overlay._heading_var.get.return_value = "Đã hết giờ sử dụng máy"
    overlay._reason_var = Mock()
    overlay._reason_var.get.return_value = "Lý do: Hết giờ"
    overlay._author_var = Mock()
    overlay._author_var.get.return_value = "Ai đặt luật: Bố"

    # Khi man hinh khoa dang mo va chinh OGK dang o foreground -> KHONG goi lift/focus_force!
    with patch("agent.tray.__main__._is_own_process_foreground", return_value=True):
        overlay.show({"reason": "Hết giờ", "set_by": "Bố"})
        overlay._enforce_topmost()
    win.lift.assert_not_called()
    win.focus_force.assert_not_called()

    # Khi tre Alt-Tab sang app khac (_is_own_process_foreground == False) -> keo len lai!
    with patch("agent.tray.__main__._is_own_process_foreground", return_value=False):
        overlay._enforce_topmost()
    win.lift.assert_called_once()
    win.focus_force.assert_called_once()

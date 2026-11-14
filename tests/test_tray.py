"""Checks the tray's visibility gate without opening a GUI during tests."""

from unittest.mock import Mock, patch

from agent.tray.__main__ import on_ready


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

"""L3 logic tests without opening dialogs or locking the real workstation."""

import json
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError

from agent.tray.__main__ import poll_once
from agent.tray.l3 import (
    PRIVACY,
    Countdown,
    LocalClient,
    NoRedirect,
    block_explanation,
    fetch_transparency_text,
    format_remaining_display,
    format_state_badge,
    format_transparency,
    idle_seconds,
    lock_workstation,
)


def test_blocks_always_require_reason_and_rule_author() -> None:
    block = {"subject": "example.test", "reason": "Giờ học", "set_by": "Mẹ"}
    assert all(value in block_explanation(block) for value in block.values())
    for key in block:
        with unittest.TestCase().assertRaises(ValueError):
            block_explanation({**block, key: ""})


def test_existing_tray_visibility_gate() -> None:
    from test_tray import (
        test_invisible_tray_stops_without_showing_notice,
        test_visible_tray_shows_notice,
    )

    test_invisible_tray_stops_without_showing_notice()
    test_visible_tray_shows_notice()


def test_win32_idle_wraparound_without_capturing_input() -> None:
    user32, kernel32 = Mock(), Mock()

    def last_input(pointer) -> bool:
        pointer._obj.dwTime = 0xFFFFFC18
        return True

    user32.GetLastInputInfo.side_effect = last_input
    kernel32.GetTickCount.return_value = 1000
    with (
        patch("agent.tray.l3.os.name", "nt"),
        patch("agent.tray.l3.ctypes.WinDLL", side_effect=[user32, kernel32], create=True),
    ):
        assert idle_seconds() == 2


def test_lock_calls_win32_without_locking_real_session() -> None:
    user32 = Mock()
    user32.LockWorkStation.return_value = True
    with (
        patch("agent.tray.l3.os.name", "nt"),
        patch("agent.tray.l3.ctypes.WinDLL", return_value=user32, create=True),
    ):
        lock_workstation()
    user32.LockWorkStation.assert_called_once_with()


def status(minutes: float) -> dict:
    return {"remaining_min": minutes, "state": "active"}


def test_warning_crossings_and_no_repetition() -> None:
    timer = Countdown()
    assert timer.update(status(11), 0)[1] == []
    for minutes in (10, 5, 1):
        assert len(timer.update(status(minutes), 1)[1]) == 1
        assert timer.update(status(minutes), 2)[1] == []


def test_grace_uses_monotonic_and_locks_only_once() -> None:
    timer = Countdown()
    assert "60" in timer.update(status(0), 100)[0]
    assert not timer.update(status(0), 159)[2]
    assert timer.update(status(0), 160)[2]
    timer.locked = True
    assert not timer.update(status(0), 161)[2]


def test_extra_time_cancels_grace_and_rearms_warning() -> None:
    timer = Countdown()
    timer.update(status(0), 0)
    assert not timer.update(status(15), 61)[2]
    assert timer.deadline is None
    assert timer.update(status(10), 62)[1]
    assert not timer.update(status(0), 63)[2]


def test_invalid_status_never_locks() -> None:
    for value in (None, True, "0", -1, float("nan"), float("inf")):
        with unittest.TestCase().assertRaises(ValueError):
            Countdown().update({"remaining_min": value}, 100)


def test_already_locked_session_does_not_lock_again() -> None:
    timer = Countdown()
    timer.update(status(0), 0)
    assert not timer.update({"remaining_min": 0, "state": "locked"}, 61)[2]


def test_local_token_required_and_redirect_rejected() -> None:
    with unittest.TestCase().assertRaises(ValueError):
        LocalClient("")
    with unittest.TestCase().assertRaises(ValueError):
        NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.org")


def test_client_only_uses_contract_status_with_bearer() -> None:
    client = LocalClient("test-only-token")
    response = Mock(status=200)
    response.geturl.return_value = "http://127.0.0.1:47800/status"
    response.read.return_value = b'{"remaining_min": 3}'
    with patch.object(client.opener, "open") as opened:
        opened.return_value.__enter__.return_value = response
        assert client.status()["remaining_min"] == 3
    request = opened.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:47800/status"
    assert request.get_header("Authorization") == "Bearer test-only-token"
    assert request.get_header("X-ogk-local-token") == "test-only-token"


def test_report_idle_posts_contract_payload_with_auth_headers() -> None:
    client = LocalClient("test-only-token")
    response = Mock(status=200)
    response.geturl.return_value = "http://127.0.0.1:47800/idle"
    response.read.return_value = b'{"status": "ok", "idle_sec": 12.5}'
    with patch.object(client.opener, "open") as opened:
        opened.return_value.__enter__.return_value = response
        result = client.report_idle(12.5)
    assert result["idle_sec"] == 12.5
    request = opened.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:47800/idle"
    assert request.method == "POST"
    assert request.get_header("Authorization") == "Bearer test-only-token"
    assert request.get_header("X-ogk-local-token") == "test-only-token"
    body = json.loads(request.data.decode("utf-8"))
    assert body == {"idle_sec": 12.5}
    assert "tray_visible" not in body
    for bad in (True, -1, float("nan"), float("inf"), "5"):
        with unittest.TestCase().assertRaises(ValueError):
            client.report_idle(bad)  # type: ignore[arg-type]


def test_poll_once_uploads_idle_and_still_fetches_status_on_idle_error() -> None:
    client = Mock()
    client.status.return_value = {"remaining_min": 10, "state": "active"}
    assert poll_once(client, idle_fn=lambda: 42.0)["remaining_min"] == 10
    client.report_idle.assert_called_once_with(42.0)
    client.status.assert_called_once_with()

    failing_client = Mock()
    failing_client.report_idle.side_effect = URLError("busy")
    failing_client.status.return_value = {"remaining_min": 0, "state": "grace"}
    assert poll_once(failing_client, idle_fn=lambda: 5.0)["state"] == "grace"
    failing_client.status.assert_called_once_with()


def test_transparency_fetches_and_formats_live_today_summary() -> None:
    client = LocalClient("test-only-token")
    payload = {
        "collected_fields": ["ts", "device_id", "subject", "unknown_field"],
        "not_collected": ["full_url", "keystrokes"],
        "today_summary": {
            "used_sec_today": 1800,
            "remaining_min": 60.0,
            "state": "active",
            "blocked_count": 2,
            "policy_version": 4,
            "set_by": "Mẹ",
        },
    }
    response = Mock(status=200)
    response.geturl.return_value = "http://127.0.0.1:47800/transparency"
    response.read.return_value = json.dumps(payload).encode("utf-8")
    with patch.object(client.opener, "open") as opened:
        opened.return_value.__enter__.return_value = response
        text = fetch_transparency_text(client)
    request = opened.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:47800/transparency"
    assert request.get_header("X-ogk-local-token") == "test-only-token"
    assert PRIVACY in text
    assert "30.0 phút" in text
    assert "60.0 phút" in text
    assert "Số lần bị chặn hôm nay: 2" in text
    assert "Người đặt luật: Mẹ" in text
    assert "v4" in text
    assert "ts, device_id, subject" in text
    assert "unknown_field" not in text

    offline_client = Mock()
    offline_client.transparency.side_effect = URLError("offline")
    fallback = fetch_transparency_text(offline_client)
    assert PRIVACY in fallback
    assert "Chưa kết nối được dịch vụ OGK" in fallback
    assert "https://" not in format_transparency({"today_summary": {"set_by": "https://bad.test"}})


def test_remaining_and_state_badge_formatting() -> None:
    assert format_remaining_display(90) == "1 giờ 30 phút"
    assert format_remaining_display(60) == "1 giờ"
    assert format_remaining_display(15) == "15 phút"
    assert format_remaining_display(0.5) == "30 giây"
    assert format_remaining_display(10, state="locked") == "Đang tạm khóa"
    assert format_state_badge("active") == ("Đang hoạt động", "ok")
    assert format_state_badge("locked") == ("Đang tạm khóa", "danger")
    assert format_state_badge("grace") == ("Sắp hết giờ (60s)", "warn")


def load_tests(
    loader: unittest.TestLoader, suite: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    return unittest.TestSuite(
        unittest.FunctionTestCase(value)
        for name, value in globals().items()
        if name.startswith("test_")
    )

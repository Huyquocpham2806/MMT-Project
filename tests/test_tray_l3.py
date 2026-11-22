"""L3 logic tests without opening dialogs or locking the real workstation."""

import unittest
from unittest.mock import Mock, patch

from agent.tray.l3 import Countdown, LocalClient, NoRedirect, idle_seconds, lock_workstation
from agent.tray.l3 import block_explanation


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
    with patch("agent.tray.l3.os.name", "nt"), patch(
        "agent.tray.l3.ctypes.WinDLL", side_effect=[user32, kernel32], create=True
    ):
        assert idle_seconds() == 2


def test_lock_calls_win32_without_locking_real_session() -> None:
    user32 = Mock()
    user32.LockWorkStation.return_value = True
    with patch("agent.tray.l3.os.name", "nt"), patch(
        "agent.tray.l3.ctypes.WinDLL", return_value=user32, create=True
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
    response = Mock()
    response.geturl.return_value = "http://127.0.0.1:47800/status"
    response.read.return_value = b'{"remaining_min": 3}'
    with patch.object(client.opener, "open") as opened:
        opened.return_value.__enter__.return_value = response
        assert client.status()["remaining_min"] == 3
    request = opened.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:47800/status"
    assert request.get_header("Authorization") == "Bearer test-only-token"


def load_tests(
    loader: unittest.TestLoader, suite: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    return unittest.TestSuite(
        unittest.FunctionTestCase(value)
        for name, value in globals().items()
        if name.startswith("test_")
    )

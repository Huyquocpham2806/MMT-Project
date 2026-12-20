"""Use pytest; no GUI, network traffic or changes to the real Windows session."""

import json
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

import pytest

from agent.tray.l5 import RequestClient, request_payload, send_child_request


def test_more_time_and_unblock_use_only_contract_fields() -> None:
    assert request_payload("more_time", "ignored", " Em đang làm bài ") == {
        "kind": "more_time",
        "subject": "",
        "note": "Em đang làm bài",
    }
    assert request_payload("unblock", "EXAMPLE.TEST", "Em cần học") == {
        "kind": "unblock",
        "subject": "example.test",
        "note": "Em cần học",
    }
    assert (
        request_payload("unblock", "notepad.exe", "Em đang học")["subject"]
        == "notepad.exe"
    )


@pytest.mark.parametrize(
    "kind,subject,note",
    [
        ("unknown", "", "Em cần học"),
        ("more_time", "", " "),
        ("more_time", "", "a" * 501),
        ("unblock", "https://example.test/path", "Em cần học"),
        ("unblock", "sub.example.test", "Em cần học"),
        ("unblock", "example.test/private", "Em cần học"),
        ("unblock", "example.test", "https://example.test/private"),
    ],
)
def test_invalid_input_sends_nothing(kind: str, subject: str, note: str) -> None:
    client = Mock()
    result = send_child_request(kind, subject, note, client)
    assert not result.ok
    client.send_request.assert_not_called()


def test_post_to_local_service_reuses_bearer_and_utf8_json() -> None:
    client = RequestClient("test-only-token")
    response = Mock(status=202)
    response.geturl.return_value = "http://127.0.0.1:47800/request"
    payload = request_payload("more_time", "", "Em đang học")
    with patch.object(client.opener, "open") as opened:
        opened.return_value.__enter__.return_value = response
        client.send_request(payload)
    request = opened.call_args.args[0]
    assert request.full_url == "http://127.0.0.1:47800/request"
    assert request.method == "POST"
    assert request.get_header("Authorization") == "Bearer test-only-token"
    assert request.get_header("X-ogk-local-token") == "test-only-token"
    assert json.loads(request.data.decode("utf-8")) == payload


def test_success_means_service_received_not_parent_approved(caplog) -> None:
    client = Mock()
    result = send_child_request("more_time", "", "Em đang học", client)
    assert result.ok
    assert "Chưa xác nhận bố mẹ" in result.message
    client.send_request.assert_called_once()


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError(),
        URLError("offline"),
        HTTPError("http://127.0.0.1:47800/request", 401, "Unauthorized", {}, None),
        ValueError("redirect refused"),
    ],
)
def test_send_failure_preserves_uncertainty_without_logging_child_note(
    error, caplog
) -> None:
    client = Mock()
    client.send_request.side_effect = error
    result = send_child_request("unblock", "example.test", "Lý do riêng của em", client)
    assert not result.ok
    assert "Chưa xác nhận gửi được" in result.message
    assert "Lý do riêng của em" not in caplog.text
    assert "[L5][agent]" in caplog.text


def test_missing_local_token_is_a_send_error(monkeypatch) -> None:
    monkeypatch.delenv("OGK_LOCAL_TOKEN", raising=False)
    assert not send_child_request("more_time", "", "Em đang học").ok

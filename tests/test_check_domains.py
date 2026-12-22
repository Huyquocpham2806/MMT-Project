"""A failed DNS lookup must never be evidence of policy enforcement."""

import struct
import unittest
from unittest.mock import patch

from check_domains import measure, passed, query


def test_dns_packet_and_compressed_answer() -> None:
    with patch("check_domains.socket.socket") as socket_class:
        sock = socket_class.return_value.__enter__.return_value

        def reply(size: int) -> bytes:
            request = sock.send.call_args.args[0]
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4)
            return request[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + request[12:] + answer + b"\xc0\x00\x02\x01"

        sock.recv.side_effect = reply
        assert query("school.example.test", 5353) == "allow"
        sock.connect.assert_called_once_with(("127.0.0.1", 5353))


def test_nxdomain_is_blocked_but_servfail_is_error() -> None:
    for flags, expected in ((0x8183, "blocked"), (0x8182, "error")):
        with patch("check_domains.socket.socket") as socket_class:
            sock = socket_class.return_value.__enter__.return_value

            def reply(size: int) -> bytes:
                request = sock.send.call_args.args[0]
                return request[:2] + struct.pack("!5H", flags, 1, 0, 0, 0) + request[12:]

            sock.recv.side_effect = reply
            assert query("blocked.example.test", 5353) == expected


def test_wrong_transaction_and_truncation_are_rejected() -> None:
    for flags in (0x8180, 0x8380):
        with patch("check_domains.socket.socket") as socket_class:
            sock = socket_class.return_value.__enter__.return_value

            def reply(size: int) -> bytes:
                request = sock.send.call_args.args[0]
                ident = struct.unpack("!H", request[:2])[0]
                if flags == 0x8180:
                    ident ^= 1
                return struct.pack("!6H", ident, flags, 1, 0, 0, 0) + request[12:]

            sock.recv.side_effect = reply
            with unittest.TestCase().assertRaises(ValueError):
                query("school.example.test", 5353)


def test_timeout_and_upstream_nxdomain_are_inconclusive() -> None:
    row = {"domain": "blocked-01.example.test", "category": "games", "expected": "block"}
    with patch("check_domains.query", side_effect=TimeoutError):
        result = measure([row], 53, 5353)
    assert result["blocked"] == 0 and result["inconclusive"] == 1
    with patch("check_domains.query", side_effect=["blocked", "blocked"]):
        assert measure([row], 53, 5353)["inconclusive"] == 1


def test_full_measurement_and_education_false_positive() -> None:
    rows = [{"domain": f"school-{n}.example.test", "category": "education",
             "expected": "allow"} for n in range(20)]
    rows.append({"domain": "blocked.example.test", "category": "games", "expected": "block"})
    with patch("check_domains.query", side_effect=["allow", "allow"] * 20 + ["allow", "blocked"]):
        assert passed(measure(rows, 53, 5353))
    with patch("check_domains.query", side_effect=["allow", "blocked"] * 21):
        result = measure(rows, 53, 5353)
    assert result["false_positive"] == 20
    assert not passed(result)


def load_tests(
    loader: unittest.TestLoader, suite: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    return unittest.TestSuite(
        unittest.FunctionTestCase(value)
        for name, value in globals().items()
        if name.startswith("test_")
    )

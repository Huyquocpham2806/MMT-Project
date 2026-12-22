"""L3 DNS measurement against local proxy; errors never count as successful blocks."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import logging
import secrets
import socket
import struct
from pathlib import Path

LOGGER = logging.getLogger(__name__)


def skip_name(packet: bytes, offset: int) -> int:
    for _ in range(128):
        size = packet[offset]
        offset += 1
        if size == 0:
            return offset
        if size & 0xC0 == 0xC0:
            if offset >= len(packet):
                raise ValueError("Truncated pointer")
            return offset + 1
        if size > 63 or offset + size > len(packet):
            raise ValueError("Invalid DNS name")
        offset += size
    raise ValueError("Invalid DNS name length")


def query(domain: str, port: int) -> str:
    labels = domain.encode("ascii").split(b".")
    if any(not label or len(label) > 63 for label in labels):
        raise ValueError("Invalid domain")
    ident = secrets.randbelow(65536)
    question = b"".join(bytes([len(label)]) + label for label in labels)
    question += b"\0\0\1\0\1"  # A, IN
    packet = struct.pack("!6H", ident, 0x100, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect(("127.0.0.1", port))
        sock.send(packet)
        reply = sock.recv(65535)
    rid, flags, questions, answers, _, _ = struct.unpack("!6H", reply[:12])
    if rid != ident or not flags & 0x8000 or flags & 0x200 or questions != 1:
        raise ValueError("Invalid or truncated DNS response")
    end = skip_name(reply, 12) + 4
    if reply[12:end] != question:
        raise ValueError("DNS question mismatch")
    rcode = flags & 15
    if rcode == 3:
        return "blocked"
    if rcode != 0:
        return "error"
    addresses = []
    for _ in range(answers):
        end = skip_name(reply, end)
        kind, cls, _, length = struct.unpack("!HHIH", reply[end:end + 10])
        end += 10
        data = reply[end:end + length]
        if len(data) != length:
            raise ValueError("Truncated record")
        if kind == 1 and cls == 1 and length == 4:
            addresses.append(ipaddress.IPv4Address(data))
        end += length
    if not addresses:
        return "error"
    return "blocked" if all(a.is_unspecified or a.is_loopback for a in addresses) else "allow"


def measure(rows: list[dict], port: int, baseline_port: int) -> dict[str, int]:
    counts = {"blocked": 0, "block_total": 0, "education": 0,
              "education_total": 0, "false_positive": 0, "inconclusive": 0,
              "allow_failures": 0}
    for row in rows:
        domain, expected = row["domain"], row["expected"]
        counts["block_total"] += int(expected == "block")
        education = row["category"] == "education" and expected == "allow"
        counts["education_total"] += int(education)
        try:
            baseline = query(domain, baseline_port)
            observed = query(domain, port)
            if baseline != "allow" or observed == "error":
                raise ValueError("No usable control result")
        except (OSError, ValueError, IndexError, struct.error):
            counts["inconclusive"] += 1
            LOGGER.warning("[L3][web] DNS %s: inconclusive", domain)
            continue
        counts["blocked"] += int(expected == "block" and observed == "blocked")
        counts["false_positive"] += int(education and observed == "blocked")
        counts["education"] += int(education and observed == "allow")
        counts["allow_failures"] += int(expected == "allow" and observed != "allow")
        LOGGER.info("[L3][web] DNS %s expected=%s observed=%s", domain, expected, observed)
    return counts


def passed(result: dict[str, int]) -> bool:
    return (result["block_total"] > 0
            and result["blocked"] / result["block_total"] >= 0.95
            and result["education_total"] >= 20
            and result["education"] == result["education_total"]
            and result["inconclusive"] == 0
            and result["allow_failures"] == 0)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=53)
    parser.add_argument("--baseline-port", type=int, required=True,
                        help="Local unfiltered DNS fixture resolver with A records for .test")
    parser.add_argument("--csv", type=Path, default=Path(__file__).resolve().parents[1]
                        / "data" / "test_domains.csv")
    args = parser.parse_args()
    if args.port == args.baseline_port or not all(
        1 <= port <= 65535 for port in (args.port, args.baseline_port)
    ):
        parser.error("Ports must be distinct and between 1 and 65535")
    with args.csv.open(encoding="utf-8", newline="") as source:
        rows = list(csv.DictReader(source))
    if not rows or any(
        not row.get("domain") or not row.get("category")
        or row.get("expected") not in {"block", "allow"} for row in rows
    ):
        parser.error("CSV must contain domain/category/expected rows")
    result = measure(rows, args.port, args.baseline_port)
    LOGGER.info("[L3][web] DNS summary %s passed=%s", result, passed(result))
    return 0 if passed(result) else 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    raise SystemExit(main())

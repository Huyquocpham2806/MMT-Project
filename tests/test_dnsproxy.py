"""Unit & loopback UDP tests cho agent/dnsproxy.py (Khoi A - Duong, Luong L1-L4/M1-M3)."""

from __future__ import annotations

import socket
import socketserver
import threading
from datetime import UTC, datetime
from pathlib import Path

from dnslib import QTYPE, RCODE, RR, A, DNSRecord

from agent.dnsproxy import (
    DNSFilterEngine,
    DNSPolicy,
    DNSProxyServer,
    extract_second_level_domain,
    load_categories_csv,
)
from agent.timekeeper import VALID_EVENT_TYPES

EVENT_KEYS = {
    "ts",
    "device_id",
    "child_id",
    "type",
    "subject",
    "duration_sec",
    "policy_id",
}


class _FakeUpstreamHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        raw, sock = self.request
        req = DNSRecord.parse(raw)
        reply = req.reply()
        reply.header.ra = 1
        qname = str(req.q.qname).rstrip(".").lower()
        ip_map = {
            "forcesafesearch.google.com": "216.239.38.120",
            "strict.bing.com": "204.79.197.220",
            "safe.duckduckgo.com": "52.149.246.39",
        }
        answer_ip = ip_map.get(qname, "93.184.216.34")
        reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(answer_ip), ttl=60))
        sock.sendto(reply.pack(), self.client_address)


class _FakeUpstreamServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True


def _udp_query(port: int, domain: str, qtype: str = "A") -> DNSRecord:
    req = DNSRecord.question(domain, qtype)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2.0)
        sock.sendto(req.pack(), ("127.0.0.1", port))
        raw, _ = sock.recvfrom(4096)
    return DNSRecord.parse(raw)


def _assert_valid_events(events: list[dict]) -> None:
    for ev in events:
        assert set(ev.keys()) == EVENT_KEYS
        assert ev["type"] in VALID_EVENT_TYPES
        assert ev["ts"].endswith("Z")
        assert isinstance(ev["duration_sec"], int) and ev["duration_sec"] == 0
        for forbidden in ("http://", "https://", "/", "\\", "?", "&"):
            assert forbidden not in ev["subject"].lower()


def test_precedence_exempt_allowed_blocked_doh_and_categories(tmp_path: Path) -> None:
    """Kiem tra dung thu tu uu tien: Exempt (NT6) > Allowed > Blocked > DoH > Category."""
    csv_file = tmp_path / "categories.csv"
    csv_file.write_text(
        "domain,category\n"
        "education-001.example.test,education\n"
        "games-01.example.test,games\n"
        "social-01.example.test,social\n"
        "blocked-01.example.test,inappropriate\n"
        "doh-01.example.test,doh\n",
        encoding="utf-8",
    )

    policy = DNSPolicy.from_policy_dict(
        {
            "policy_id": "pol_dns_01",
            "policy_version": 3,
            "child_id": "ch_01",
            "set_by": "Mẹ",
            "domain_rules": {
                # Co tinh thu chan ca 111.gov.vn va wikipedia.org de kiem tra do uu tien.
                "blocked": ["111.gov.vn", "wikipedia.org", "example-games.test"],
                "allowed": ["wikipedia.org", "games-01.example.test"],
                "blocked_categories": ["games", "social", "inappropriate"],
            },
            "exempt": ["custom-school.edu.vn"],
            "safesearch": True,
        }
    )

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=policy,
        category_map=load_categories_csv(csv_file),
    )

    # 1. Exempt (NT6) thang tat ca (ke ca subdomain).
    assert engine.evaluate_domain("111.gov.vn").action == "allow"
    assert engine.evaluate_domain("hotline.111.gov.vn").rule == "exempt"
    assert engine.evaluate_domain("portal.school.example.edu.vn").rule == "exempt"
    assert engine.evaluate_domain("lms.custom-school.edu.vn").rule == "exempt"

    # 2. Allowed thang Blocked va Category.
    assert engine.evaluate_domain("en.wikipedia.org").rule == "allowed"
    assert engine.evaluate_domain("sub.games-01.example.test").rule == "allowed"

    # 3. Blocked chan ten mien goc va toan bo subdomain.
    d_block = engine.evaluate_domain("play.example-games.test")
    assert d_block.action == "block" and d_block.rule == "blocked"

    # 4. DoH canary va endpoint bi chan (M3).
    assert engine.evaluate_domain("use-application-dns.net").rule == "doh"
    assert engine.evaluate_domain("dns.google").rule == "doh"
    assert engine.evaluate_domain("mozilla.cloudflare-dns.com").rule == "doh"
    assert engine.evaluate_domain("doh-01.example.test").rule == "doh"

    # 5. Category chan nhom social/inappropriate (ke ca subdomain), cho phep education.
    assert engine.evaluate_domain("m.social-01.example.test").rule == "category:social"
    assert engine.evaluate_domain("blocked-01.example.test").rule == "category:inappropriate"
    assert engine.evaluate_domain("education-001.example.test").action == "allow"


def test_safesearch_rewrites_to_cname_and_resolved_a_record() -> None:
    """Tieu chi F2: ep SafeSearch anh xa www.google.com -> forcesafesearch.google.com."""
    events: list[dict] = []

    def fake_upstream(raw_query: bytes) -> bytes:
        req = DNSRecord.parse(raw_query)
        rep = req.reply()
        rep.header.ra = 1
        qname = str(req.q.qname).rstrip(".").lower()
        if qname == "forcesafesearch.google.com":
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("216.239.38.120"), ttl=300))
        elif qname == "strict.bing.com":
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("204.79.197.220"), ttl=300))
        return rep.pack()

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {"policy_id": "pol_ss", "child_id": "ch_01", "safesearch": True}
        ),
        upstream_forward_fn=fake_upstream,
        on_event=events.append,
        wall_clock_fn=lambda: datetime(2026, 11, 16, 4, 0, 0, tzinfo=UTC),
    )

    google_reply = DNSRecord.parse(
        engine.handle_dns_packet(DNSRecord.question("www.google.com", "A").pack())
    )
    assert google_reply.header.rcode == RCODE.NOERROR
    cnames = [str(rr.rdata).rstrip(".") for rr in google_reply.rr if rr.rtype == QTYPE.CNAME]
    ips = [str(rr.rdata) for rr in google_reply.rr if rr.rtype == QTYPE.A]
    assert "forcesafesearch.google.com" in cnames
    assert "216.239.38.120" in ips

    bing_reply = DNSRecord.parse(
        engine.handle_dns_packet(DNSRecord.question("bing.com", "A").pack())
    )
    assert any(
        rr.rtype == QTYPE.CNAME and str(rr.rdata).rstrip(".") == "strict.bing.com"
        for rr in bing_reply.rr
    )
    assert [ev["subject"] for ev in events] == ["google.com", "bing.com"]
    _assert_valid_events(events)


def test_udp_dns_proxy_end_to_end_60_safe_domains() -> None:
    """Tieu chi F2: chay UDP that tren 60 ten mien an toan -> chan >=95%, 0% chan nham giao duc."""
    upstream = _FakeUpstreamServer(("127.0.0.1", 0), _FakeUpstreamHandler)
    upstream_port = upstream.server_address[1]
    up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
    up_thread.start()

    # Bo 60 ten mien an toan theo dung phu luc de bai (khong dung mien nguoi lon).
    edu_domains = [
        "moet.gov.vn",
        "vnu.edu.vn",
        "vnuhcm.edu.vn",
        "hust.edu.vn",
        "hcmut.edu.vn",
        "hcmus.edu.vn",
        "uit.edu.vn",
        "uel.edu.vn",
        "ussh.vnu.edu.vn",
        "uet.vnu.edu.vn",
        "ulis.vnu.edu.vn",
        "hnue.edu.vn",
        "hcmue.edu.vn",
        "ctu.edu.vn",
        "udn.vn",
        "hueuni.edu.vn",
        "tlu.edu.vn",
        "neu.edu.vn",
        "ftu.edu.vn",
        "ptit.edu.vn",
    ]
    ent_domains = [f"entertainment-{i:02d}.example.test" for i in range(1, 11)]
    social_domains = [f"social-{i:02d}.example.test" for i in range(1, 9)]
    games_domains = [f"games-{i:02d}.example.test" for i in range(1, 8)]
    doh_domains = [f"doh-{i:02d}.example.test" for i in range(1, 6)]
    inappropriate_domains = [f"blocked-{i:02d}.example.test" for i in range(1, 11)]

    cat_map: dict[str, str] = {}
    for d in edu_domains:
        cat_map[d] = "education"
    for d in ent_domains:
        cat_map[d] = "entertainment"
    for d in social_domains:
        cat_map[d] = "social"
    for d in games_domains:
        cat_map[d] = "games"
    for d in doh_domains:
        cat_map[d] = "doh"
    for d in inappropriate_domains:
        cat_map[d] = "inappropriate"

    events: list[dict] = []
    blocks: list[dict[str, str]] = []
    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {
                "policy_id": "pol_l3",
                "policy_version": 5,
                "child_id": "ch_01",
                "set_by": "Mẹ",
                "domain_rules": {
                    "blocked": [],
                    "allowed": [],
                    "blocked_categories": ["games", "social", "inappropriate"],
                },
                "safesearch": True,
            }
        ),
        category_map=cat_map,
        upstream_host="127.0.0.1",
        upstream_port=upstream_port,
        on_event=events.append,
        on_block=blocks.append,
    )

    try:
        with DNSProxyServer(engine, listen_host="127.0.0.1", listen_port=0) as proxy:
            # 20 ten mien giao duc + 10 giai tri -> 0 duong tinh gia.
            edu_false_positives = 0
            for domain in edu_domains:
                rep = _udp_query(proxy.bound_port, domain)
                if rep.header.rcode != RCODE.NOERROR or not rep.rr:
                    edu_false_positives += 1
            assert edu_false_positives == 0

            for domain in ent_domains:
                rep = _udp_query(proxy.bound_port, domain)
                assert rep.header.rcode == RCODE.NOERROR

            # 30 ten mien can chan (8 social + 7 games + 5 doh + 10 inappropriate) -> >= 95%.
            must_block = social_domains + games_domains + doh_domains + inappropriate_domains
            blocked_ok = 0
            for domain in must_block:
                rep = _udp_query(proxy.bound_port, domain)
                if rep.header.rcode == RCODE.NXDOMAIN:
                    blocked_ok += 1
            assert blocked_ok / len(must_block) >= 0.95
            assert blocked_ok == len(must_block)
    finally:
        upstream.shutdown()
        upstream.server_close()

    assert len(blocks) == 30
    assert all(b["set_by"] == "Mẹ" and b["reason"] and b["subject"] for b in blocks)
    _assert_valid_events(events)


def test_second_level_domain_extraction_hot_reload_and_malformed_packet() -> None:
    """Kiem tra rut gon ten mien cap 2 (NT2), nap nong policy (L2) va chong goi loi."""
    assert extract_second_level_domain("sub.deep.youtube.com.") == "youtube.com"
    assert extract_second_level_domain("uet.vnu.edu.vn") == "vnu.edu.vn"
    assert extract_second_level_domain("111.gov.vn") == "111.gov.vn"
    assert extract_second_level_domain("https://example.com/secret?token=1") == ""

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict({"policy_version": 1, "domain_rules": {"blocked": []}}),
    )
    assert engine.evaluate_domain("new-game.example.test").action == "allow"

    # Nap nong policy v2 chan new-game.example.test.
    engine.update_policy(
        {
            "policy_version": 2,
            "set_by": "Bố",
            "domain_rules": {"blocked": ["new-game.example.test"]},
        }
    )
    decision = engine.evaluate_domain("play.new-game.example.test")
    assert decision.action == "block"
    assert engine.policy.set_by == "Bố"

    # Goi tin DNS hong khong lam sap proxy.
    assert engine.handle_dns_packet(b"\x00\x01broken") == b""


def test_dns_flood_qps_limit_oversized_packet_and_self_loop_guard() -> None:
    """Chong tan cong DNS flood (REFUSED), goi qua lon, ten mien sai nhan va vong lap DNS."""
    import pytest

    from agent.dnsproxy import MAX_DNS_PACKET_BYTES, normalize_domain

    assert normalize_domain(".bad.example.com") == ""
    assert normalize_domain("a..example.com") == ""
    assert normalize_domain("bad\x00domain.com") == ""

    mono = [10.0]
    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict({"domain_rules": {"blocked": ["example-games.test"]}}),
        max_qps=2,
        monotonic_fn=lambda: mono[0],
    )
    assert engine.handle_dns_packet(b"A" * (MAX_DNS_PACKET_BYTES + 1)) == b""

    pkt = DNSRecord.question("example-games.test", "A").pack()
    assert DNSRecord.parse(engine.handle_dns_packet(pkt)).header.rcode == RCODE.NXDOMAIN
    assert DNSRecord.parse(engine.handle_dns_packet(pkt)).header.rcode == RCODE.NXDOMAIN
    # Truy van thu 3 trong cung 1 giay vuot max_qps=2 -> tra REFUSED.
    assert DNSRecord.parse(engine.handle_dns_packet(pkt)).header.rcode == RCODE.REFUSED

    # Chong cau hinh vong lap upstream == listen.
    loop_engine = DNSFilterEngine(
        device_id="dev_01",
        upstream_host="127.0.0.1",
        upstream_port=5353,
    )
    with pytest.raises(ValueError):
        DNSProxyServer(loop_engine, listen_host="127.0.0.1", listen_port=5353)


def test_safesearch_regional_precedence_over_allowed_and_tcp_dns_proxy() -> None:
    """Kiem tra SafeSearch google.* khong bi allowed tat, DoH uu tien hon allowed, va TCP/53."""
    import struct

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {
                "domain_rules": {
                    "allowed": ["google.com", "dns.google"],
                    "blocked": ["example-games.test"],
                },
                "safesearch": True,
                "block_doh": True,
            }
        ),
    )

    # 1. Them google.com vao allowed KHONG tat SafeSearch; phu luon google.co.uk / images.google.com.
    assert engine.evaluate_domain("www.google.com").action == "safesearch"
    assert (
        engine.evaluate_domain("www.google.co.uk").safesearch_target == "forcesafesearch.google.com"
    )
    assert (
        engine.evaluate_domain("images.google.com").safesearch_target
        == "forcesafesearch.google.com"
    )
    assert (
        engine.evaluate_domain("search.brave.com").safesearch_target == "forcesafe.search.brave.com"
    )

    # 2. Them dns.google vao allowed KHONG tat chan DoH.
    assert engine.evaluate_domain("dns.google").rule == "doh"

    # 3. Kiem tra DNS over TCP (RFC 1035) chan dung NXDOMAIN.
    with DNSProxyServer(engine, listen_host="127.0.0.1", listen_port=0, enable_tcp=True) as proxy:
        pkt = DNSRecord.question("play.example-games.test", "A").pack()
        with socket.create_connection(("127.0.0.1", proxy.bound_port), timeout=2.0) as tcp_sock:
            tcp_sock.sendall(struct.pack("!H", len(pkt)) + pkt)
            resp_len = struct.unpack("!H", tcp_sock.recv(2))[0]
            raw_resp = tcp_sock.recv(resp_len)
        parsed = DNSRecord.parse(raw_resp)
        assert parsed.header.rcode == RCODE.NXDOMAIN

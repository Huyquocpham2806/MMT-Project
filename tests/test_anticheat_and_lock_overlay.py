"""Adversarial anti-cheat & lock-overlay verification suite for OGK Agent."""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

from dnslib import CNAME, QTYPE, RCODE, RR, A, DNSRecord

from agent.dnsproxy import DOH_BLOCK_DOMAINS, DNSFilterEngine, DNSPolicy
from agent.platform_win import (
    apply_browser_doh_disable,
    apply_dns_firewall_guard,
    clear_hosts_managed_block,
    remove_dns_firewall_guard,
    restore_browser_doh_policies,
    sync_hosts_doh_block,
)
from agent.service import AgentConfig, OGKAgentCore, build_default_policy
from agent.timekeeper import Timekeeper

VN_TZ = timezone(timedelta(hours=7))


def _ok_proc(stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


def test_clock_tampering_all_vectors_cannot_cheat_quota_or_manual_lock() -> None:
    """Kiem tra toan dien cac kich ban doi gio: lui, tua, doi mui gio, reboot qua nua dem, reboot go khoa."""
    mono = [1000.0]
    wall = [
        datetime(2026, 12, 28, 13, 0, 0, tzinfo=UTC)
    ]  # 20:00 gio VN (con trong lich 07:00-21:00)

    pol = build_default_policy(child_id="ch_01", policy_id="pol_ac", set_by="Mẹ", version=2)
    pol["daily_quota_min"] = {"weekday": 30, "weekend": 60}
    pol["timezone"] = "Asia/Ho_Chi_Minh"

    tk = Timekeeper(
        device_id="dev_01",
        policy=pol,
        monotonic_fn=lambda: mono[0],
        wall_clock_fn=lambda: wall[0],
    )

    # 1. Dung 25 phut (1500s).
    mono[0] += 1500.0
    wall[0] += timedelta(seconds=1500)
    tk.tick()
    assert tk.used_sec_today == 1500

    # 2. Lui gio Windows -3 gio khi dang chay -> quota KHONG tang, ghi clock_tamper.
    mono[0] += 10.0
    wall[0] -= timedelta(hours=3)
    res_back = tk.tick()
    assert res_back.clock_tamper_detected is True
    assert tk.used_sec_today == 1510

    # 3. Tua TIEN gio Windows +24 gio sang ngay mai khi dang chay -> KHONG reset quota!
    mono[0] += 10.0
    wall[0] += timedelta(hours=27)
    tk.tick()
    assert tk.used_sec_today == 1520

    # 4. Reboot + tua TIEN gio BIOS chi +5 gio qua 00:00 (20:25 -> 01:25 hom sau) khi mat mang!
    saved = tk.export_state()
    mono_reboot = [50.0]
    wall_fake_tomorrow = [datetime(2026, 12, 28, 18, 25, 0, tzinfo=UTC)]  # 01:25 VN ngay 29/12
    tk_reboot = Timekeeper(
        device_id="dev_01",
        policy=pol,
        monotonic_fn=lambda: mono_reboot[0],
        wall_clock_fn=lambda: wall_fake_tomorrow[0],
    )
    tk_reboot.restore_state(saved)
    # Khong duoc reset ve 0 khi chua co server_ts xac nhan ngay moi!
    assert tk_reboot.used_sec_today == 1520

    # 5. Khi co mang lai va Server tra server_ts that (van la 20:30 ngay 28/12) -> giu nguyen 1520s & bao clock_skew!
    skew_ev = tk_reboot.sync_server_time("2026-12-28T13:30:00Z")
    assert skew_ev is not None and skew_ev["subject"] == "clock_skew"
    assert tk_reboot.used_sec_today == 1520

    # 6. Sang hom sau that su (07:30 VN ngay 29/12 = 00:30 UTC) duoc Server xac nhan -> reset sach ve 0!
    tk_reboot.sync_server_time("2026-12-29T00:30:00Z")
    assert tk_reboot.used_sec_today == 0

    # 7. Phu huynh bam Khoa ngay -> tre reboot may -> phai GIU NGUYEN trang thai locked!
    tk_reboot.apply_command("lock", set_by="Bố")
    saved_locked = tk_reboot.export_state()
    assert saved_locked["manual_lock"] is True

    tk_after_lock_reboot = Timekeeper(
        device_id="dev_01",
        policy=pol,
        monotonic_fn=lambda: 10.0,
        wall_clock_fn=lambda: datetime(2026, 12, 29, 0, 35, 0, tzinfo=UTC),
    )
    tk_after_lock_reboot.restore_state(saved_locked)
    tick_locked = tk_after_lock_reboot.tick()
    assert tick_locked.state == "locked"
    assert tick_locked.remaining_sec == 0.0
    assert tick_locked.last_block is not None and tick_locked.last_block["set_by"] == "Bố"

    # Chi khi phu huynh bam Mo khoa moi duoc mo!
    tk_after_lock_reboot.apply_command("unlock", minutes=30, set_by="Bố")
    assert tk_after_lock_reboot.tick().state == "active"


def test_domain_evasion_aliases_cname_cloaking_https_qtype_and_exempt() -> None:
    """Kiem tra chong lach ten mien: subdomain, viet hoa, alias fb/tiktok/youtu.be, CNAME cloaking, HTTPS qtype."""
    blocks: list[dict[str, str]] = []
    events: list[dict] = []

    def fake_upstream(raw_query: bytes) -> bytes:
        req = DNSRecord.parse(raw_query)
        qname = str(req.q.qname).rstrip(".").lower()
        rep = req.reply()
        rep.header.ra = 1
        if qname == "sneaky-alias.example.test":
            # Gia lap CNAME cloaking tro bi mat toi www.facebook.com.
            rep.add_answer(RR(req.q.qname, QTYPE.CNAME, rdata=CNAME("www.facebook.com."), ttl=60))
            rep.add_answer(RR("www.facebook.com.", QTYPE.A, rdata=A("157.240.1.35"), ttl=60))
        else:
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("192.0.2.10"), ttl=60))
        return rep.pack()

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {
                "policy_id": "pol_dns_ac",
                "policy_version": 5,
                "child_id": "ch_01",
                "set_by": "Mẹ",
                "domain_rules": {
                    "blocked": ["facebook.com", "tiktok.com", "youtube.com", "111.gov.vn"],
                    "allowed": ["wikipedia.org", "dns.google"],
                    "blocked_categories": [],
                },
                "exempt": ["school.example.edu.vn", "111.gov.vn"],
                "safesearch": True,
                "block_doh": True,
            }
        ),
        upstream_forward_fn=fake_upstream,
        on_block=blocks.append,
        on_event=events.append,
    )

    # 1. Chinh xac, viet hoa, dau cham cuoi, subdomain, alias dong hanh -> deu bi chan NXDOMAIN.
    evasion_domains = [
        "facebook.com",
        "FaCeBoOk.CoM.",
        "www.facebook.com",
        "m.facebook.com",
        "fb.com",
        "m.me",
        "static.xx.fbcdn.net",
        "tiktok.com",
        "vm.tiktok.com",
        "api16.tiktokv.com",
        "p16-sign.tiktokcdn.com",
        "youtu.be",
        "r1.googlevideo.com",
        "dns.google",
        "cloudflare-dns.com",
        "use-application-dns.net",
    ]
    for dom in evasion_domains:
        for qtype in ("A", "AAAA", "HTTPS"):
            pkt = DNSRecord.question(dom, qtype).pack()
            reply = DNSRecord.parse(engine.handle_dns_packet(pkt))
            assert reply.header.rcode == RCODE.NXDOMAIN, f"{dom} ({qtype}) must be blocked"

    # 2. CNAME cloaking tro toi www.facebook.com phai bi de thanh NXDOMAIN!
    cloaked_pkt = DNSRecord.question("sneaky-alias.example.test", "A").pack()
    cloaked_reply = DNSRecord.parse(engine.handle_dns_packet(cloaked_pkt))
    assert cloaked_reply.header.rcode == RCODE.NXDOMAIN
    assert any(b["subject"] == "facebook.com" and "CNAME" in b["reason"] for b in blocks)

    # 3. Mien chan vinh vien 111.gov.vn va truong hoc van LUON duoc phep du bo me lo them vao blocked.
    for safe_dom in ("111.gov.vn", "school.example.edu.vn", "wikipedia.org"):
        pkt = DNSRecord.question(safe_dom, "A").pack()
        reply = DNSRecord.parse(engine.handle_dns_packet(pkt))
        assert reply.header.rcode == RCODE.NOERROR


def test_windows_dns_hardening_hosts_registry_and_firewall_apply_and_restore(
    tmp_path: Path,
) -> None:
    """Kiem tra bat/go sach se Registry DoH, Firewall IPv6/DoH/DoT va khoi hosts DoH."""
    cmds: list[list[str]] = []

    def fake_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        cmds.append(list(args))
        return _ok_proc()

    assert apply_browser_doh_disable(runner=fake_runner) is True
    assert any("CocCoc" in " ".join(c) and "BuiltInDnsClientEnabled" in c for c in cmds)
    assert any("Edge" in " ".join(c) and "DnsOverHttpsMode" in c for c in cmds)
    assert any("Firefox" in " ".join(c) and "Locked" in c for c in cmds)

    assert restore_browser_doh_policies(runner=fake_runner) is True
    assert any(c[:2] == ["reg", "delete"] for c in cmds)

    fw_cmds: list[list[str]] = []

    def fw_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        fw_cmds.append(list(args))
        return _ok_proc()

    assert apply_dns_firewall_guard(runner=fw_runner) is True
    assert any("OGK-DNS-Guard-Block-IPv6-DNS-UDP" in " ".join(c) for c in fw_cmds)
    assert any("OGK-DNS-Guard-Block-Public-DoH-TCP443" in " ".join(c) for c in fw_cmds)
    assert remove_dns_firewall_guard(runner=fw_runner) is True

    # Tep hosts giu nguyen noi dung nguoi dung va go sach khi dung Agent.
    fake_hosts = tmp_path / "hosts"
    fake_hosts.write_text("127.0.0.1 my-local-app.test\n", encoding="utf-8")
    assert sync_hosts_doh_block(sorted(DOH_BLOCK_DOMAINS), hosts_path=fake_hosts) is True
    updated = fake_hosts.read_text(encoding="utf-8")
    assert "127.0.0.1 my-local-app.test" in updated
    assert "0.0.0.0 dns.google" in updated
    assert ":: cloudflare-dns.com" in updated

    assert clear_hosts_managed_block(hosts_path=fake_hosts) is True
    restored = fake_hosts.read_text(encoding="utf-8")
    assert restored == "127.0.0.1 my-local-app.test\n"


def test_lock_overlay_mode_defers_os_lock_when_tray_alive_and_falls_back_if_tray_dead(
    tmp_path: Path,
) -> None:
    """Che do overlay nhuong man hinh khoa cho Tray (co nut Xin them gio), nhung fallback OS neu Tray chet."""
    mono = [100.0]
    os_locks: list[float] = []
    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path,
            local_token="tok-overlay-test-123",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
            lock_mode="overlay",
            tray_heartbeat_timeout_sec=15.0,
        ),
        monotonic_fn=lambda: mono[0],
        lock_workstation_fn=lambda: os_locks.append(mono[0]) or True,
    )

    # 1. Tray dang hoat dong -> lenh lock chuyen state="locked" va KHONG goi Win+L OS lock.
    core.mark_tray_seen()
    core.handle_command({"id": "cmd_ov_1", "cmd": "lock", "set_by": "Mẹ"})
    status = core.get_local_status()
    assert status["state"] == "locked"
    assert status["lock_mode"] == "overlay"
    assert status["last_block"]["set_by"] == "Mẹ"
    assert len(os_locks) == 0

    # Vong lap thuc thi van giu locked ma khong da ra Win+L khi Tray dang song.
    mono[0] += 4.0
    core.mark_tray_seen()
    core.step_enforcement()
    assert len(os_locks) == 0

    # 2. Neu tre tat Tray (mat ket noi qua 15s) -> tu dong fallback sang OS LockWorkStation!
    mono[0] += 20.0
    core.step_enforcement()
    assert len(os_locks) == 1

    # 3. Phu huynh bam Mo khoa -> quay ve active ngay.
    core.handle_command({"id": "cmd_ov_2", "cmd": "unlock", "set_by": "Mẹ"})
    assert core.get_local_status()["state"] == "active"


def test_parent_approving_unblock_request_automatically_unblocks_domain_and_app(
    tmp_path: Path,
) -> None:
    """Tre xin mo chan facebook.com & charmap.exe -> phu huynh bam Dong y -> tu dong cap nhat Policy & mo chan that."""
    import secrets

    from fastapi.testclient import TestClient

    from agent.sync import AgentSyncClient
    from common.schemas import default_schedule_6_11
    from server.config import Settings
    from server.main import create_app

    app = create_app(
        settings=Settings(
            env="test",
            database_url=f"sqlite:///{tmp_path / 'unblock_e2e.db'}",
            jwt_secret=secrets.token_urlsafe(32),
            master_key=secrets.token_bytes(32),
            cookie_secure=False,
        )
    )
    parent = TestClient(app)
    assert (
        parent.post(
            "/auth/register",
            json={
                "email": "unblock@example.test",
                "password": "SafePassword2026",
                "display_name": "Mẹ",
            },
        ).status_code
        == 201
    )
    csrf = parent.post(
        "/auth/login",
        json={"email": "unblock@example.test", "password": "SafePassword2026"},
    ).json()["csrf_token"]
    child_id = parent.post(
        "/children", json={"name": "Bé Minh"}, headers={"X-CSRF-Token": csrf}
    ).json()["child_id"]
    code = parent.post(
        "/enroll/code", json={"child_id": child_id}, headers={"X-CSRF-Token": csrf}
    ).json()["code"]

    sync = AgentSyncClient(
        server_url="http://testserver",
        state_dir=tmp_path / "sync",
        http_client=TestClient(app),
    )
    creds = sync.enroll(code=code, fingerprint="fp-unblock-1", hostname="WIN11-UNBLOCK")

    # 1. Phu huynh chan facebook.com va charmap.exe (v2).
    put = parent.put(
        f"/children/{child_id}/policy",
        headers={"X-CSRF-Token": csrf},
        json={
            "age_group": "6-11",
            "set_by": "Mẹ",
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": default_schedule_6_11(),
            "warnings_min": [10, 5, 1],
            "grace_sec": 60,
            "app_rules": {
                "mode": "blocklist",
                "items": [{"name": "charmap.exe", "sha256": "a" * 64, "reason": "Tạm chặn thử"}],
            },
            "domain_rules": {
                "blocked": ["facebook.com", "tiktok.com"],
                "allowed": [],
                "blocked_categories": ["social"],
            },
            "safesearch": True,
            "exempt": ["111.gov.vn", "school.example.edu.vn"],
            "offline": {"mode": "fail_open_limited", "after_days": 3},
        },
    )
    assert put.status_code == 200

    core = OGKAgentCore(
        AgentConfig(
            device_id=creds.device_id,
            data_dir=tmp_path / "agent",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        sync_client=sync,
    )
    core.sync_once()
    assert core.dns_engine.evaluate_domain("facebook.com").action == "block"
    assert core.dns_engine.evaluate_domain("tiktok.com").action == "block"
    assert core.appctl.evaluate_process("charmap.exe")[0] is True

    # 2. Tre gui yeu cau xin mo chan facebook.com -> phu huynh bam Dong y!
    req_dom = sync.submit_request("unblock", "facebook.com", "Em cần lấy tài liệu nhóm lớp")
    resp_dom = parent.post(
        f"/requests/{req_dom['request_id']}/respond",
        json={"decision": "approved", "reply": "Mẹ mở Facebook cho con nhé"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp_dom.status_code == 200

    # Agent nhan sync_policy + dong bo -> facebook.com DUOC MO CHAN, tiktok.com van bi chan!
    core.handle_command({"id": "sync_test_1", "cmd": "sync_policy"})
    core.sync_once()
    assert core.policy_version == 3
    assert core.dns_engine.evaluate_domain("facebook.com").action == "allow"
    assert core.dns_engine.evaluate_domain("www.facebook.com").action == "allow"
    assert core.dns_engine.evaluate_domain("tiktok.com").action == "block"

    # 3. Tre gui yeu cau xin mo chan charmap.exe -> phu huynh bam Dong y -> app duoc mo chan!
    req_app = sync.submit_request("unblock", "charmap.exe", "Em cần gõ ký tự đặc biệt")
    resp_app = parent.post(
        f"/requests/{req_app['request_id']}/respond",
        json={"decision": "approved", "reply": "OK con"},
        headers={"X-CSRF-Token": csrf},
    )
    assert resp_app.status_code == 200
    core.sync_once()
    assert core.policy_version == 4
    assert core.appctl.evaluate_process("charmap.exe")[0] is False

    # 4. Phu huynh CHAN LAI facebook.com (ke ca khi allowed van con sot facebook.com)
    # -> Server tu dong go trung khop khoi allowed de chan lai co hieu luc ngay!
    reblock = parent.put(
        f"/children/{child_id}/policy",
        headers={"X-CSRF-Token": csrf},
        json={
            "age_group": "6-11",
            "set_by": "Mẹ",
            "daily_quota_min": {"weekday": 90, "weekend": 120},
            "schedule": default_schedule_6_11(),
            "warnings_min": [10, 5, 1],
            "grace_sec": 60,
            "app_rules": {"mode": "blocklist", "items": []},
            "domain_rules": {
                "blocked": ["facebook.com"],
                "allowed": ["wikipedia.org", "facebook.com"],
                "blocked_categories": ["social"],
            },
            "safesearch": True,
            "exempt": ["111.gov.vn", "school.example.edu.vn"],
            "offline": {"mode": "fail_open_limited", "after_days": 3},
        },
    )
    assert reblock.status_code == 200
    assert "facebook.com" not in reblock.json()["domain_rules"]["allowed"]
    core.sync_once()
    assert core.policy_version == 5
    assert core.dns_engine.evaluate_domain("facebook.com").action == "block"
    assert core.dns_engine.evaluate_domain("fbcdn.net").action == "block"

    # 5. Su kien cu tu lan ghep doi truoc trong sync_queue.db khong duoc lam 403 block lo moi!
    sync.store.enqueue_event(
        {
            "idempotency_key": "stale-old-device-ev-1",
            "ts": "2026-12-28T06:00:00Z",
            "device_id": "dev_old_removed",
            "child_id": "ch_old_removed",
            "type": "domain_query",
            "subject": "wikipedia.org",
            "duration_sec": 0,
            "policy_id": "pol_old",
        }
    )
    sync.queue_event("domain_query", "wikipedia.org", 0, "pol_5")
    flushed = sync.flush_events()
    assert flushed["accepted"] == 1


def test_upstream_dns_ttl_capped_for_fast_reblock() -> None:
    """TTL chuyen tiep tu upstream phai bi gioi han <= 15s de chan lai an nhanh tren trinh duyet."""

    def long_ttl_upstream(raw_query: bytes) -> bytes:
        req = DNSRecord.parse(raw_query)
        rep = req.reply()
        rep.header.ra = 1
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("198.51.100.9"), ttl=1800))
        return rep.pack()

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {"domain_rules": {"blocked": [], "allowed": [], "blocked_categories": []}}
        ),
        upstream_forward_fn=long_ttl_upstream,
    )
    reply = DNSRecord.parse(engine.handle_dns_packet(DNSRecord.question("tiktok.com", "A").pack()))
    assert reply.header.rcode == RCODE.NOERROR
    assert reply.rr[0].ttl == 15


def test_reblocking_records_public_ips_and_cuts_active_sockets_safely() -> None:
    """Khi chan lien tiep nhieu mien, cong don IP theo tung mien (khong ghi de) & chuyen DWORD chuan."""
    import socket
    import struct

    from agent.platform_win import (
        _ipv4_dword_to_str,
        block_active_ips_temporarily,
        clear_temp_ip_block,
        unblock_temp_domain_ips,
    )

    dword = struct.unpack("<I", socket.inet_aton("23.218.12.34"))[0]
    assert _ipv4_dword_to_str(dword) == "23.218.12.34"

    def fake_upstream(raw_query: bytes) -> bytes:
        req = DNSRecord.parse(raw_query)
        rep = req.reply()
        rep.header.ra = 1
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("23.218.12.34"), ttl=120))
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("192.168.1.8"), ttl=120))
        return rep.pack()

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {"domain_rules": {"blocked": [], "allowed": [], "blocked_categories": []}}
        ),
        upstream_forward_fn=fake_upstream,
    )
    engine.handle_dns_packet(DNSRecord.question("www.tiktok.com", "A").pack())
    ips = engine.get_recent_ips_for_domains({"tiktok.com"})
    assert ips == ["23.218.12.34"]

    cmds: list[list[str]] = []

    def fake_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        cmds.append(list(args))
        return _ok_proc()

    clear_temp_ip_block(runner=fake_runner)
    cmds.clear()

    # Chan TikTok truoc, sau do chan tiep YouTube -> PHAI giu CA HAI IP (khong ghi de).
    assert (
        block_active_ips_temporarily(
            ["23.218.12.34", "127.0.0.1", "192.168.1.8"],
            domain_key="tiktok.com",
            runner=fake_runner,
        )
        is True
    )
    assert (
        block_active_ips_temporarily(
            ["142.250.190.46"],
            domain_key="youtube.com",
            runner=fake_runner,
        )
        is True
    )
    add_cmds = [c for c in cmds if "add" in c and "OGK-DNS-Guard-Cut-Blocked-IPs" in " ".join(c)]
    assert len(add_cmds) == 2
    assert "23.218.12.34" in " ".join(add_cmds[-1])
    assert "142.250.190.46" in " ".join(add_cmds[-1])
    assert "127.0.0.1" not in " ".join(add_cmds[-1])
    assert "192.168.1.8" not in " ".join(add_cmds[-1])

    # Mo chan rieng tiktok.com -> go IP TikTok nhung VAN giu IP YouTube!
    cmds.clear()
    assert unblock_temp_domain_ips({"tiktok.com"}, runner=fake_runner) is True
    add_after_unblock = [c for c in cmds if "add" in c]
    assert len(add_after_unblock) == 1
    assert "142.250.190.46" in " ".join(add_after_unblock[0])
    assert "23.218.12.34" not in " ".join(add_after_unblock[0])

    assert clear_temp_ip_block(runner=fake_runner) is True


def test_blocked_dns_sets_short_soa_negative_ttl_and_unblocking_allows_companion_cdns() -> None:
    """NXDOMAIN phai kem SOA TTL=5s de tranh cache treo sau mo chan; mo tiktok.com cho phep luon CDN."""

    def fake_upstream(raw_query: bytes) -> bytes:
        req = DNSRecord.parse(raw_query)
        qname = str(req.q.qname).rstrip(".").lower()
        rep = req.reply()
        rep.header.ra = 1
        if qname == "cloaked.example.test":
            rep.add_answer(RR(req.q.qname, QTYPE.CNAME, rdata=CNAME("www.tiktok.com."), ttl=60))
        else:
            rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("198.51.100.5"), ttl=60))
        return rep.pack()

    engine = DNSFilterEngine(
        device_id="dev_01",
        policy=DNSPolicy.from_policy_dict(
            {
                "policy_id": "pol_soa",
                "policy_version": 1,
                "child_id": "ch_01",
                "set_by": "Bố Huy",
                "domain_rules": {
                    "blocked": ["tiktok.com"],
                    "allowed": [],
                    "blocked_categories": [],
                },
            }
        ),
        upstream_forward_fn=fake_upstream,
    )

    for query_domain in ("www.tiktok.com", "cloaked.example.test"):
        rep = DNSRecord.parse(
            engine.handle_dns_packet(DNSRecord.question(query_domain, "A").pack())
        )
        assert rep.header.rcode == RCODE.NXDOMAIN
        soa_records = [rr for rr in rep.auth if rr.rtype == QTYPE.SOA]
        assert len(soa_records) == 1
        assert soa_records[0].ttl == 5
        assert soa_records[0].rdata.times[4] == 5

    # Khi phu huynh mo chan tiktok.com (them vao allowed), toan bo CDN dong hanh cung phai duoc mo.
    engine.update_policy(
        {
            "policy_id": "pol_soa",
            "policy_version": 2,
            "child_id": "ch_01",
            "set_by": "Bố Huy",
            "domain_rules": {
                "blocked": ["tiktok.com"],
                "allowed": ["tiktok.com"],
                "blocked_categories": [],
            },
        }
    )
    for dom in ("tiktok.com", "www.tiktok.com", "tiktokv.com", "tiktokcdn.com", "ttwstatic.com"):
        assert engine.evaluate_domain(dom).action == "allow", f"{dom} must be allowed after unblock"


def test_block_seq_repeats_after_cooldown_and_reset_cli_cleans_data_dir(tmp_path: Path) -> None:
    """block_seq tang lai sau 8s de Tray hien lai popup chan; --reset xoa sach thu muc du lieu."""
    from agent.service import main as agent_main

    mono = [100.0]
    core = OGKAgentCore(
        AgentConfig(
            device_id="dev_01",
            data_dir=tmp_path / "agent_seq",
            local_token="tok-seq-12345678",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        monotonic_fn=lambda: mono[0],
    )
    assert core.get_local_status()["block_seq"] == 0

    core._on_enforcement_block({"subject": "tiktok.com", "reason": "Bị chặn", "set_by": "Bố Huy"})
    assert core.get_local_status()["block_seq"] == 1

    # Lap lai cung ten mien sau 2s -> chua tang (tranh spam popup lien tuc).
    mono[0] += 2.0
    core._on_enforcement_block({"subject": "tiktok.com", "reason": "Bị chặn", "set_by": "Bố Huy"})
    assert core.get_local_status()["block_seq"] == 1

    # Sau 9s mo lai TikTok -> tang block_seq len 2 de Tray hien lai thong bao giai thich.
    mono[0] += 9.0
    core._on_enforcement_block({"subject": "tiktok.com", "reason": "Bị chặn", "set_by": "Bố Huy"})
    assert core.get_local_status()["block_seq"] == 2

    # Ten mien khac -> tang ngay lap tuc.
    mono[0] += 1.0
    core._on_enforcement_block({"subject": "facebook.com", "reason": "Bị chặn", "set_by": "Bố Huy"})
    assert core.get_local_status()["block_seq"] == 3

    # Goi stop() hai lan (nhu khi nut X + finally cung chay) phai an toan tuyet doi.
    core.stop()
    core.stop()

    # Lenh --reset phai xoa sach thu muc du lieu cuc bo.
    reset_dir = tmp_path / "demo_to_reset"
    reset_dir.mkdir()
    (reset_dir / "device_creds.dat").write_text("secret-placeholder", encoding="utf-8")
    (reset_dir / "local_ipc.token").write_text("tok", encoding="utf-8")
    assert agent_main(["--reset", "--data-dir", str(reset_dir)]) == 0
    assert not reset_dir.exists()

    # Ghep doi thiet bi MOI (dev_new) KHONG duoc ke thua used_sec_today (80 phut) tu dev_old!
    re_enroll_dir = tmp_path / "re_enroll_fresh"
    core_old = OGKAgentCore(
        AgentConfig(
            device_id="dev_old_80m",
            data_dir=re_enroll_dir,
            local_token="tok-old-12345678",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        monotonic_fn=lambda: mono[0],
    )
    core_old.timekeeper._used_sec_today = 4800.0  # 80 phut cu
    core_old.persist_runtime_state()
    core_old.stop()

    core_new = OGKAgentCore(
        AgentConfig(
            device_id="dev_new_fresh",
            data_dir=re_enroll_dir,
            local_token="tok-new-12345678",
            enable_ipc=False,
            enable_dns_proxy=False,
            enforce_tray_presence=False,
        ),
        monotonic_fn=lambda: mono[0],
    )
    assert core_new.timekeeper.used_sec_today == 0
    core_new.stop()

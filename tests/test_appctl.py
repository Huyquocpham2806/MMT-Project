"""Unit tests cho agent/appctl.py (Khoi A - Duong, Luong L2/L3/L4)."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import psutil
import pytest

from agent.appctl import AppController, AppPolicy, FileHashCache, sanitize_app_name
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


class FakeProcess:
    """Tien trinh gia lap tuong thich giao dien psutil.Process."""

    def __init__(
        self,
        pid: int,
        name: str,
        exe: str | None = None,
        *,
        stubborn: bool = False,
    ) -> None:
        self.info = {"pid": pid, "name": name, "exe": exe}
        self.terminated = False
        self.killed = False
        self._stubborn = stubborn

    def terminate(self) -> None:
        self.terminated = True

    def wait(self, timeout: float | None = None) -> int:
        if self._stubborn:
            raise psutil.TimeoutExpired(seconds=timeout or 0)
        return 0

    def kill(self) -> None:
        self.killed = True


def _assert_valid_events(events: list[dict]) -> None:
    for ev in events:
        assert set(ev.keys()) == EVENT_KEYS
        assert ev["type"] in VALID_EVENT_TYPES
        assert ev["ts"].endswith("Z")
        assert isinstance(ev["duration_sec"], int) and ev["duration_sec"] >= 0
        for forbidden in ("http://", "https://", "/", "\\", "?", "&"):
            assert forbidden not in ev["subject"].lower()


def _make_policy(**overrides: object) -> dict:
    base: dict = {
        "policy_id": "pol_app_01",
        "policy_version": 1,
        "child_id": "ch_01",
        "set_by": "Mẹ",
        "app_rules": {
            "mode": "blocklist",
            "items": [],
        },
    }
    base.update(overrides)
    return base


def test_sha256_detects_renamed_executable_and_uses_hash_cache(tmp_path: Path) -> None:
    """Tieu chi F2: doi ten notepad.exe -> game.exe (hoac hocbai.exe) van bi nhan dien bang SHA-256."""
    original_exe = tmp_path / "notepad.exe"
    original_exe.write_bytes(b"MZ-fake-notepad-binary-content-v1")
    expected_hash = hashlib.sha256(original_exe.read_bytes()).hexdigest()

    # Gia lap tre sao chep va doi ten tep de ne chan theo ten.
    renamed_exe = tmp_path / "hocbai.exe"
    renamed_exe.write_bytes(original_exe.read_bytes())

    cache = FileHashCache()
    proc_renamed = FakeProcess(pid=2001, name="hocbai.exe", exe=str(renamed_exe))
    procs = [proc_renamed]

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [
                    {
                        "name": "notepad.exe",
                        "sha256": expected_hash,
                        "reason": "Trò chơi ngoài giờ",
                    }
                ],
            }
        ),
        hash_cache=cache,
        process_iter_fn=lambda _attrs: list(procs),
        own_pids={0, 4},
        wall_clock_fn=lambda: datetime(2026, 11, 16, 2, 0, 0, tzinfo=UTC),
    )

    res1 = ctl.scan_once()
    assert proc_renamed.terminated is True
    assert len(res1.blocked) == 1
    assert res1.blocked[0]["matched_by"] == "sha256"
    assert res1.blocked[0]["subject"] == "hocbai.exe"
    assert res1.blocked[0]["reason"] == "Trò chơi ngoài giờ"
    assert res1.blocked[0]["set_by"] == "Mẹ"
    assert res1.last_block == {
        "subject": "hocbai.exe",
        "reason": "Trò chơi ngoài giờ",
        "set_by": "Mẹ",
    }
    assert any(ev["type"] == "blocked_app" and ev["subject"] == "hocbai.exe" for ev in res1.events)
    _assert_valid_events(res1.events)
    assert cache.misses == 1
    assert cache.hits == 0

    # Quet lan 2 voi cung tep chua sua -> trung cache, khong bam lai tu dia.
    res2 = ctl.scan_once()
    assert len(res2.blocked) == 1
    assert cache.hits == 1
    assert cache.misses == 1

    # Neu tep bi sua noi dung (kich thuoc thay doi) -> tu dong tinh lai SHA-256.
    renamed_exe.write_bytes(b"different-clean-study-app-binary-content")
    res3 = ctl.scan_once()
    assert res3.blocked == []
    assert cache.misses == 2


def test_protected_windows_processes_are_never_terminated() -> None:
    """Rang buoc an toan (NT6): tuyet doi khong tat explorer.exe, svchost.exe, winlogon.exe..."""
    sys_procs = [
        FakeProcess(pid=100, name="explorer.exe"),
        FakeProcess(pid=101, name="svchost.exe"),
        FakeProcess(pid=102, name="winlogon.exe"),
        FakeProcess(pid=103, name="narrator.exe"),
        FakeProcess(pid=104, name="ogk-tray.exe"),
    ]
    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [
                    {"name": "explorer.exe", "sha256": "", "reason": "Thử chặn nhầm"},
                    {"name": "svchost.exe", "sha256": "", "reason": "Thử chặn nhầm"},
                ],
            }
        ),
        process_iter_fn=lambda _attrs: list(sys_procs),
        own_pids={0, 4},
    )

    res = ctl.scan_once()
    assert res.blocked == []
    assert res.events == []
    assert all(not p.terminated and not p.killed for p in sys_procs)


def test_allowlist_mode_enforces_pinned_hash_and_blocks_unknown_apps(tmp_path: Path) -> None:
    """Che do allowlist: chi cho phep app khop luat (va chong doi ten neu ghim SHA-256)."""
    study_exe = tmp_path / "study.exe"
    study_exe.write_bytes(b"official-study-app")
    study_hash = hashlib.sha256(study_exe.read_bytes()).hexdigest()

    fake_study_exe = tmp_path / "fake_dir" / "study.exe"
    fake_study_exe.parent.mkdir()
    fake_study_exe.write_bytes(b"disguised-game-renamed-to-study")

    p_real = FakeProcess(pid=3001, name="study.exe", exe=str(study_exe))
    p_fake = FakeProcess(pid=3002, name="study.exe", exe=str(fake_study_exe), stubborn=True)
    p_game = FakeProcess(pid=3003, name="game.exe", exe=None)

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            set_by="Bố",
            app_rules={
                "mode": "allowlist",
                "items": [{"name": "study.exe", "sha256": study_hash, "reason": "Học tập"}],
            },
        ),
        process_iter_fn=lambda _attrs: [p_real, p_fake, p_game],
        own_pids={0, 4},
    )

    res = ctl.scan_once()
    assert not p_real.terminated
    assert p_fake.terminated and p_fake.killed  # bi terminate + fallback kill do stubborn
    assert p_game.terminated
    assert len(res.blocked) == 2
    assert res.last_block is not None and res.last_block["set_by"] == "Bố"
    _assert_valid_events(res.events)


def test_app_start_stop_duration_tracking_and_hot_policy_reload() -> None:
    """Luong L2 & L4: dem thoi luong app_start/app_stop bang monotonic va nap nong policy."""
    mono = [100.0]
    p_browser = FakeProcess(pid=4001, name="chrome.exe")
    current_procs: list[FakeProcess] = [p_browser]

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(),
        process_iter_fn=lambda _attrs: list(current_procs),
        monotonic_fn=lambda: mono[0],
        wall_clock_fn=lambda: datetime(2026, 11, 16, 3, 0, 0, tzinfo=UTC),
        own_pids={0, 4},
    )

    r1 = ctl.scan_once()
    assert [(e["type"], e["subject"], e["duration_sec"]) for e in r1.events] == [
        ("app_start", "chrome.exe", 0)
    ]
    _assert_valid_events(r1.events)

    # Sau 45 giay dong trinh duyet -> phat app_stop voi duration_sec == 45.
    mono[0] += 45.0
    current_procs.clear()
    r2 = ctl.scan_once()
    assert [(e["type"], e["subject"], e["duration_sec"]) for e in r2.events] == [
        ("app_stop", "chrome.exe", 45)
    ]
    _assert_valid_events(r2.events)

    # Nap nong policy v2 chan game.exe.
    ctl.update_policy(
        _make_policy(
            policy_version=2,
            app_rules={
                "mode": "blocklist",
                "items": [{"name": "game.exe", "sha256": "", "reason": "Hết giờ chơi"}],
            },
        )
    )
    assert ctl.policy.policy_version == 2
    p_game = FakeProcess(pid=4002, name="game.exe")
    current_procs.append(p_game)
    r3 = ctl.scan_once()
    assert p_game.terminated is True
    assert any(e["type"] == "blocked_app" and e["subject"] == "game.exe" for e in r3.events)


def test_sanitize_and_invalid_policy_rejected() -> None:
    """Bao dam du lieu toi thieu va tu choi mode/sha256 sai dinh dang."""
    assert sanitize_app_name(r"C:\Program Files\App\Chrome.EXE") == "chrome.exe"
    assert sanitize_app_name("https://example.com/app.exe?a=1") == ""

    with pytest.raises(ValueError):
        AppPolicy.from_policy_dict(_make_policy(app_rules={"mode": "invalid", "items": []}))
    with pytest.raises(ValueError):
        AppPolicy.from_policy_dict(
            _make_policy(
                app_rules={
                    "mode": "blocklist",
                    "items": [{"name": "game.exe", "sha256": "not-a-valid-sha256", "reason": "x"}],
                }
            )
        )


def test_spoofing_system_process_name_in_user_folder_is_blocked(tmp_path: Path) -> None:
    """Chong vuot rao: doi ten game.exe thanh explorer.exe / svchost.exe / ogk-tray.exe van bi chan."""
    game_bytes = b"MZ-blocked-game-binary-payload"
    game_hash = hashlib.sha256(game_bytes).hexdigest()

    fake_explorer = tmp_path / "explorer.exe"
    fake_explorer.write_bytes(game_bytes)
    fake_svchost = tmp_path / "svchost.exe"
    fake_svchost.write_bytes(game_bytes)
    fake_tray = tmp_path / "ogk-tray.exe"
    fake_tray.write_bytes(game_bytes)

    p_real_explorer = FakeProcess(pid=5001, name="explorer.exe", exe=r"C:\Windows\explorer.exe")
    p_real_svchost = FakeProcess(
        pid=5002, name="svchost.exe", exe=r"C:\Windows\System32\svchost.exe"
    )
    p_spoof_explorer = FakeProcess(pid=5003, name="explorer.exe", exe=str(fake_explorer))
    p_spoof_svchost = FakeProcess(pid=5004, name="svchost.exe", exe=str(fake_svchost))
    p_spoof_tray = FakeProcess(pid=5005, name="ogk-tray.exe", exe=str(fake_tray))

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [
                    {
                        "name": "game.exe",
                        "sha256": game_hash,
                        "reason": "Trò chơi giả mạo tiến trình hệ thống",
                    }
                ],
            }
        ),
        process_iter_fn=lambda _attrs: [
            p_real_explorer,
            p_real_svchost,
            p_spoof_explorer,
            p_spoof_svchost,
            p_spoof_tray,
        ],
        own_pids={0, 4},
    )

    res = ctl.scan_once()
    # Tien trinh Windows that o C:\Windows tuyet doi khong bi dung vao.
    assert not p_real_explorer.terminated
    assert not p_real_svchost.terminated
    # Ca 3 ban gia mao trong thu muc nguoi dung deu bi bat bang SHA-256 va ket thuc.
    assert p_spoof_explorer.terminated
    assert p_spoof_svchost.terminated
    assert p_spoof_tray.terminated
    assert len(res.blocked) == 3
    assert all(item["matched_by"] == "sha256" for item in res.blocked)
    # Chong path traversal gia mao thu muc System32.
    assert not ctl.is_protected_process(
        "explorer.exe",
        pid=5006,
        exe_path=r"C:\Windows\System32\..\..\Users\Child\Desktop\explorer.exe",
    )


def test_hash_cache_lru_cap_oversized_skip_and_trailing_dot_name(tmp_path: Path) -> None:
    """Chong DoS tran RAM cache hash, bo qua tep qua lon va chuan hoa ten co dau cham cuoi."""
    assert sanitize_app_name("Game.EXE...") == "game.exe"

    cache = FileHashCache(max_entries=16, max_file_bytes=1024)
    for idx in range(20):
        f = tmp_path / f"app_{idx}.exe"
        f.write_bytes(f"payload-{idx}".encode())
        assert cache.get_sha256(f) is not None
    assert len(cache._cache) == 16  # khong vuot nguong LRU

    huge = tmp_path / "huge.exe"
    huge.write_bytes(b"X" * 2048)
    assert cache.get_sha256(huge) is None


def _build_minimal_pe_bytes(section_payload: bytes) -> bytes:
    """Tao tep PE toi thieu hop le (MZ + PE header + 1 section) de kiem thu PE overlay."""
    import struct

    dos = bytearray(64)
    dos[0:2] = b"MZ"
    e_lfanew = 64
    struct.pack_into("<I", dos, 0x3C, e_lfanew)
    pe_hdr = bytearray(24)
    pe_hdr[0:4] = b"PE\x00\x00"
    struct.pack_into("<H", pe_hdr, 6, 1)  # NumberOfSections = 1
    struct.pack_into("<H", pe_hdr, 20, 0)  # SizeOfOptionalHeader = 0
    sec_hdr = bytearray(40)
    sec_hdr[0:5] = b".text"
    raw_ptr = 64 + 24 + 40
    struct.pack_into("<II", sec_hdr, 16, len(section_payload), raw_ptr)
    return bytes(dos) + bytes(pe_hdr) + bytes(sec_hdr) + section_payload


def test_pe_overlay_append_and_oversized_padding_still_blocked_and_flush_durations(
    tmp_path: Path,
) -> None:
    """Chong noi 1 byte (hoac don rac vuot max_file_bytes) vao cuoi PE .exe & chot thoi luong."""
    clean_pe = _build_minimal_pe_bytes(b"GAME-MACHINE-CODE-PAYLOAD" * 16)
    original_hash = hashlib.sha256(clean_pe).hexdigest()

    # Gia lap tre doi ten + noi 1 byte PE overlay -> SHA-256 toan tep thay doi.
    overlay_1b = tmp_path / "hocbai_1b.exe"
    overlay_1b.write_bytes(clean_pe + b"\x00")
    assert hashlib.sha256(overlay_1b.read_bytes()).hexdigest() != original_hash

    # Gia lap tre don rac vuot max_file_bytes=2048 de ne bam toan tep.
    padded_big = tmp_path / "hocbai_padded.exe"
    padded_big.write_bytes(clean_pe + (b"\x90" * 4096))

    p1 = FakeProcess(pid=6001, name="hocbai_1b.exe", exe=str(overlay_1b))
    p2 = FakeProcess(pid=6002, name="hocbai_padded.exe", exe=str(padded_big))
    p_ok = FakeProcess(pid=6003, name="study.exe", exe=None)

    mono = [100.0]
    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [
                    {
                        "name": "game.exe",
                        "sha256": original_hash,
                        "reason": "Trò chơi đã chèn PE overlay",
                    }
                ],
            }
        ),
        hash_cache=FileHashCache(max_file_bytes=2048),
        process_iter_fn=lambda _attrs: [p1, p2, p_ok],
        monotonic_fn=lambda: mono[0],
        own_pids={0, 4},
    )

    res = ctl.scan_once()
    assert p1.terminated is True
    assert p2.terminated is True
    assert not p_ok.terminated
    assert len(res.blocked) == 2
    assert all(b["matched_by"] == "pe_sha256" for b in res.blocked)

    # Kiem tra flush_active_durations chot thoi luong app dang mo truoc khi tat may.
    mono[0] += 120.0
    flushed = ctl.flush_active_durations(clear_active=False)
    assert len(flushed) == 1
    assert flushed[0]["type"] == "app_stop"
    assert flushed[0]["subject"] == "study.exe"
    assert flushed[0]["duration_sec"] == 120


def test_background_os_noise_skipped_from_telemetry_but_still_enforced_if_blocked() -> None:
    """Tien trinh nen OS khong lam nhieu Top 10 app nhung van bi chan neu nam trong blocklist."""
    p_noise = FakeProcess(pid=7001, name="backgroundtaskhost.exe")
    p_user = FakeProcess(pid=7002, name="chrome.exe")
    p_blocked_noise = FakeProcess(pid=7003, name="dllhost.exe")

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [{"name": "dllhost.exe", "sha256": "", "reason": "Bị chặn thử nghiệm"}],
            }
        ),
        process_iter_fn=lambda _attrs: [p_noise, p_user, p_blocked_noise],
        own_pids={0, 4},
    )
    res = ctl.scan_once()
    assert p_blocked_noise.terminated is True
    started = [ev["subject"] for ev in res.events if ev["type"] == "app_start"]
    assert started == ["chrome.exe"]
    assert any(ev["type"] == "blocked_app" and ev["subject"] == "dllhost.exe" for ev in res.events)


def test_foreground_only_tracking_ignores_background_daemons_while_still_blocking_background_apps() -> (
    None
):
    """Chi tinh thoi luong cho dung 1 app hien tren man hinh chinh; app bi chan o nen van bi tat."""
    mono = [200.0]
    fg_pid: list[int | None] = [8003]

    p_amd = FakeProcess(pid=8001, name="amdfendrsr.exe")
    p_zalo_bg = FakeProcess(pid=8002, name="zaloattest.exe")
    p_chrome = FakeProcess(pid=8003, name="chrome.exe")
    p_word = FakeProcess(pid=8004, name="winword.exe")
    p_game_bg = FakeProcess(pid=8005, name="game.exe")
    procs = [p_amd, p_zalo_bg, p_chrome, p_word, p_game_bg]

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [{"name": "game.exe", "sha256": "", "reason": "Không chơi game giờ học"}],
            }
        ),
        process_iter_fn=lambda _attrs: list(procs),
        foreground_pid_fn=lambda: fg_pid[0],
        monotonic_fn=lambda: mono[0],
        wall_clock_fn=lambda: datetime(2026, 12, 28, 8, 0, 0, tzinfo=UTC),
        own_pids={0, 4},
    )

    # 1. Chi chrome.exe dang o cua so chinh -> chi chrome.exe co app_start; game.exe o nen van bi chan.
    r1 = ctl.scan_once(track_usage=True)
    assert p_game_bg.terminated is True
    assert [ev["subject"] for ev in r1.events if ev["type"] == "app_start"] == ["chrome.exe"]
    assert any(ev["type"] == "blocked_app" and ev["subject"] == "game.exe" for ev in r1.events)
    _assert_valid_events(r1.events)

    # 2. Sau 30s chuyen cua so sang winword.exe -> chrome.exe chot 30s, winword.exe bat dau dem.
    procs.remove(p_game_bg)
    mono[0] += 30.0
    fg_pid[0] = 8004
    r2 = ctl.scan_once(track_usage=True)
    assert {(e["type"], e["subject"], e["duration_sec"]) for e in r2.events} == {
        ("app_stop", "chrome.exe", 30),
        ("app_start", "winword.exe", 0),
    }
    _assert_valid_events(r2.events)

    # 3. Khi khoa man hinh / nghi (track_usage=False) -> chot winword.exe 20s va dung dem.
    mono[0] += 20.0
    r3 = ctl.scan_once(track_usage=False)
    assert [(e["type"], e["subject"], e["duration_sec"]) for e in r3.events] == [
        ("app_stop", "winword.exe", 20),
    ]
    _assert_valid_events(r3.events)


def test_app_companion_aliases_block_word_excel_discord_and_roblox() -> None:
    """Chan theo ten than thien (word.exe/discord.exe/roblox.exe) phai tat dung tien trinh Windows."""
    p_word = FakeProcess(pid=9001, name="WINWORD.EXE")
    p_excel = FakeProcess(pid=9002, name="EXCEL.EXE")
    p_discord = FakeProcess(pid=9003, name="DiscordPTB.exe")
    p_roblox = FakeProcess(pid=9004, name="RobloxPlayerBeta.exe")
    p_safe = FakeProcess(pid=9005, name="chrome.exe")

    ctl = AppController(
        device_id="dev_01",
        policy=_make_policy(
            app_rules={
                "mode": "blocklist",
                "items": [
                    {"name": "word.exe", "sha256": "", "reason": "Chặn thử Word"},
                    {"name": "excel.exe", "sha256": "", "reason": "Chặn thử Excel"},
                    {"name": "discord.exe", "sha256": "", "reason": "Chặn Discord"},
                    {"name": "roblox.exe", "sha256": "", "reason": "Chặn Roblox"},
                ],
            }
        ),
        process_iter_fn=lambda _attrs: [p_word, p_excel, p_discord, p_roblox, p_safe],
        own_pids={0, 4},
    )
    res = ctl.scan_once()
    assert p_word.terminated is True
    assert p_excel.terminated is True
    assert p_discord.terminated is True
    assert p_roblox.terminated is True
    assert p_safe.terminated is False
    blocked_names = {b["subject"] for b in res.blocked}
    assert blocked_names == {"winword.exe", "excel.exe", "discordptb.exe", "robloxplayerbeta.exe"}
    _assert_valid_events(res.events)

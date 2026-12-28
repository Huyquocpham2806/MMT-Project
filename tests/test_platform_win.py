"""Unit tests cho agent/platform_win.py (Khoi A - Duong, Luong L1/L3/M3/M5)."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent.platform_win import (
    SID_ADMINISTRATORS,
    SID_AUTHENTICATED_USERS,
    SID_SYSTEM,
    apply_admin_only_acl,
    apply_local_token_acl,
    configure_service_recovery,
    dpapi_protect,
    dpapi_unprotect,
    ensure_all_interfaces_loopback_dns,
    ensure_loopback_dns,
    flush_dns_cache,
    get_device_fingerprint,
    is_tray_process_running,
    is_workstation_locked,
    load_or_create_local_token,
    load_protected_secret,
    restore_interface_dns_dhcp,
    save_protected_secret,
    verify_local_token,
)


def _ok_result(stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=[], returncode=0, stdout=stdout, stderr="")


def test_dpapi_roundtrip_and_protected_secret_file(tmp_path: Path) -> None:
    """Kiem tra ma hoa/giai ma DPAPI va luu tep bi mat khong o dang plain text."""
    plaintext = b"ogk-device-secret-32bytes-test-value"
    entropy = b"ogk-unit-test-entropy"

    protected = dpapi_protect(plaintext, local_machine=False, entropy=entropy)
    if sys.platform == "win32":
        assert protected != plaintext
        assert plaintext not in protected
        with pytest.raises(OSError):
            dpapi_unprotect(protected, entropy=b"wrong-entropy")

    assert dpapi_unprotect(protected, entropy=entropy) == plaintext

    secret_file = tmp_path / "device_secret.dat"
    save_protected_secret(secret_file, plaintext, local_machine=False)
    raw_disk = secret_file.read_bytes()
    if sys.platform == "win32":
        assert plaintext not in raw_disk
    assert load_protected_secret(secret_file) == plaintext


def test_local_token_generation_env_override_and_constant_time_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Kiem tra sinh token ngau nhien, uu tien env OGK_LOCAL_TOKEN va xac thuc."""
    monkeypatch.delenv("OGK_LOCAL_TOKEN", raising=False)
    generated = load_or_create_local_token(tmp_path)
    assert len(generated) >= 32
    # Goi lai phai doc dung token da luu.
    assert load_or_create_local_token(tmp_path) == generated

    assert verify_local_token(generated, generated)
    assert not verify_local_token(generated, generated + "x")
    assert not verify_local_token(generated, "")
    assert not verify_local_token(generated, None)
    assert not verify_local_token(generated, f"{generated} ")

    monkeypatch.setenv("OGK_LOCAL_TOKEN", "env-provided-token-123456")
    assert load_or_create_local_token(tmp_path) == "env-provided-token-123456"


def test_acl_helpers_use_well_known_sids_without_inheritance(tmp_path: Path) -> None:
    """Kiem tra icacls chi cap quyen SYSTEM + Administrators va xoa inheritance."""
    recorded: list[list[str]] = []

    def fake_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        recorded.append(list(args))
        return _ok_result()

    assert apply_admin_only_acl(tmp_path, runner=fake_runner)
    assert recorded[-1][:4] == ["icacls", str(tmp_path), "/inheritance:r", "/grant:r"]
    assert f"{SID_SYSTEM}:(OI)(CI)F" in recorded[-1]
    assert f"{SID_ADMINISTRATORS}:(OI)(CI)F" in recorded[-1]

    token_file = tmp_path / "local_ipc.token"
    token_file.write_text("tok", encoding="utf-8")
    assert apply_local_token_acl(token_file, runner=fake_runner)
    assert f"{SID_SYSTEM}:F" in recorded[-1]
    assert f"{SID_ADMINISTRATORS}:F" in recorded[-1]
    assert f"{SID_AUTHENTICATED_USERS}:R" in recorded[-1]


def test_configure_service_recovery_and_reject_invalid_name() -> None:
    """Kiem tra cau hinh SCM tu khoi dong lai sau 5s (M5) va chong injection ten."""
    calls: list[list[str]] = []

    def fake_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        calls.append(list(args))
        return _ok_result()

    assert configure_service_recovery("OGKAgent", restart_delay_ms=5000, runner=fake_runner)
    assert len(calls) == 2
    assert calls[0][:3] == ["sc.exe", "failure", "OGKAgent"]
    assert "actions= restart/5000/restart/5000/restart/10000" in calls[0]
    assert calls[1] == ["sc.exe", "failureflag", "OGKAgent", "1"]

    with pytest.raises(ValueError):
        configure_service_recovery("OGKAgent & calc.exe", runner=fake_runner)


def test_dns_watchdog_detects_8_8_8_8_and_restores_loopback() -> None:
    """Kiem tra M3: phat hien tre doi DNS sang 8.8.8.8 va tu khôi phuc ve 127.0.0.1."""
    commands: list[list[str]] = []
    dns_output = (
        'Configuration for interface "Wi-Fi"\n    Statically Configured DNS Servers: 8.8.8.8\n'
    )

    def fake_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        cmd = list(args)
        commands.append(cmd)
        if "show" in cmd:
            return _ok_result(stdout=dns_output)
        return _ok_result()

    restored, observed = ensure_loopback_dns("Wi-Fi", runner=fake_runner)
    assert restored is True
    assert observed == ["8.8.8.8"]
    assert any("set" in c and "127.0.0.1" in c for c in commands)

    # Khi DNS da dung 127.0.0.1 -> khong goi lenh set thua.
    commands.clear()
    dns_output = "Statically Configured DNS Servers: 127.0.0.1\n"
    restored2, observed2 = ensure_loopback_dns("Wi-Fi", runner=fake_runner)
    assert restored2 is False
    assert observed2 == ["127.0.0.1"]
    assert len(commands) == 1

    # Khi dung Agent -> khoi phuc DHCP.
    assert restore_interface_dns_dhcp("Wi-Fi", runner=fake_runner)
    assert "dhcp" in commands[-1]

    # Chong command injection trong ten card mang.
    with pytest.raises(ValueError):
        ensure_loopback_dns('Wi-Fi" & calc.exe', runner=fake_runner)


def test_device_fingerprint_and_tray_process_detection() -> None:
    """Kiem tra fingerprint SHA-256 on dinh va nhan dien tien trinh Tray UI (NT1)."""
    fp1 = get_device_fingerprint()
    fp2 = get_device_fingerprint()
    assert fp1 == fp2
    assert len(fp1) == 64
    assert all(ch in "0123456789abcdef" for ch in fp1)

    fake_procs_running = [
        SimpleNamespace(
            info={"name": "python.exe", "exe": None, "cmdline": ["python", "-m", "agent.tray"]}
        )
    ]
    fake_procs_absent = [
        SimpleNamespace(info={"name": "explorer.exe", "exe": None, "cmdline": ["explorer.exe"]})
    ]
    fake_procs_spoofed_cmd = [
        SimpleNamespace(
            info={
                "name": "cmd.exe",
                "exe": r"C:\Windows\System32\cmd.exe",
                "cmdline": ["cmd.exe", "/c", "echo", "agent.tray"],
            }
        ),
        SimpleNamespace(
            info={
                "name": "ogk-tray.exe",
                "exe": r"C:\Users\Minh\Desktop\ogk-tray.exe",
                "cmdline": [],
            }
        ),
    ]
    assert is_tray_process_running(lambda _attrs: fake_procs_running) is True
    assert is_tray_process_running(lambda _attrs: fake_procs_absent) is False
    assert is_tray_process_running(lambda _attrs: fake_procs_spoofed_cmd) is False


def test_spoofed_logonui_cannot_fake_lock_and_ipv6_multi_interface_dns() -> None:
    """Chong gia mao LogonUI.exe de dong bang dem gio & bao ve da card mang + IPv6."""
    # 1. Gia mao LogonUI.exe o thu muc nguoi dung hoac sai user SYSTEM -> KHONG bi lua.
    spoof_procs = [
        SimpleNamespace(
            info={
                "name": "LogonUI.exe",
                "exe": r"C:\Users\Minh\Desktop\LogonUI.exe",
                "username": r"PC\Minh",
            }
        )
    ]
    assert (
        is_workstation_locked(
            process_iter_fn=lambda _attrs: spoof_procs,
            wts_lock_query_fn=lambda _sid: None,
            active_session_fn=lambda: 1,
        )
        is False
    )

    # 2. LogonUI.exe that trong System32 chay duoi NT AUTHORITY\SYSTEM -> True.
    real_logonui = [
        SimpleNamespace(
            info={
                "name": "LogonUI.exe",
                "exe": r"C:\Windows\System32\LogonUI.exe",
                "username": r"NT AUTHORITY\SYSTEM",
            }
        )
    ]
    assert (
        is_workstation_locked(
            process_iter_fn=lambda _attrs: real_logonui,
            wts_lock_query_fn=lambda _sid: None,
            active_session_fn=lambda: 1,
        )
        is True
    )

    # 3. WTSQuerySessionInformation bao LOCK -> True ngay lap tuc.
    assert (
        is_workstation_locked(
            process_iter_fn=lambda _attrs: [],
            wts_lock_query_fn=lambda _sid: True,
            active_session_fn=lambda: 1,
        )
        is True
    )

    # 4. Da card mang + IPv6 + flush DNS cache.
    cmds: list[list[str]] = []

    def fake_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        cmd = list(args)
        cmds.append(cmd)
        if "show" in cmd:
            return _ok_result(stdout="Statically Configured DNS Servers: 8.8.8.8\n")
        return _ok_result()

    res = ensure_all_interfaces_loopback_dns(["Wi-Fi", "Ethernet"], runner=fake_runner)
    assert res == {"Wi-Fi": True, "Ethernet": True}
    assert any("ipv6" in c and "::1" in c for c in cmds)
    assert flush_dns_cache(runner=fake_runner) is True
    assert cmds[-1] == ["ipconfig", "/flushdns"]


def test_wts_info_ex_struct_parses_session_flags_without_state_offset_bug() -> None:
    """Xac minh WTSINFOEXW doc dung SessionFlags (offset 16 tren 64-bit), khong doc nham SessionState."""
    from agent.platform_win import _parse_wts_info_ex_locked, _WTSInfoExW

    # Khi man hinh dang mo tren Windows 64-bit: SessionState=0 (WTSActive), SessionFlags=1 (UNLOCK).
    unlocked = _WTSInfoExW()
    unlocked.Level = 1
    unlocked.Data.WTSInfoExLevel1.SessionId = 1
    unlocked.Data.WTSInfoExLevel1.SessionState = 0
    unlocked.Data.WTSInfoExLevel1.SessionFlags = 1
    assert _parse_wts_info_ex_locked(bytes(unlocked)) is False

    # Khi man hinh bi khoa: SessionFlags=0 (LOCK).
    locked = _WTSInfoExW()
    locked.Level = 1
    locked.Data.WTSInfoExLevel1.SessionId = 1
    locked.Data.WTSInfoExLevel1.SessionState = 0
    locked.Data.WTSInfoExLevel1.SessionFlags = 0
    assert _parse_wts_info_ex_locked(bytes(locked)) is True

    # Unknown flag (-1) -> None de fallback sang kiem tra khac.
    unknown = _WTSInfoExW()
    unknown.Level = 1
    unknown.Data.WTSInfoExLevel1.SessionFlags = -1
    assert _parse_wts_info_ex_locked(bytes(unknown)) is None

"""Lop truu tuong he dieu hanh Windows cho OGK-Agent (Khoi A - Duong).

Module nay gom toan bo thao tac dac thu Windows 10/11:
1. Bao ve bi mat tai cho bang Windows DPAPI (``CryptProtectData`` / ``CryptUnprotectData``).
2. Khoa quyen truy cap thu muc du lieu trong ``ProgramData`` bang ACL theo SID chuan
   (chi ``SYSTEM`` va ``Administrators`` duoc ghi).
3. Cau hinh Windows Service Recovery (``sc.exe failure``) de SCM tu khoi dong lai
   khi dich vu bi dung dot ngot (M5).
4. Quan ly token IPC cuc bo (``127.0.0.1:47800``) voi so sanh thoi gian hang so.
5. Phat hien phien nguoi dung tuong tac, trang thai khoa man hinh, idle va khoa may.
6. Quan ly va bao ve cau hinh DNS card mang (127.0.0.1) chong doi DNS thu cong (M3).
"""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes
import hashlib
import hmac
import logging
import os
import re
import secrets
import socket
import subprocess
import sys
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import psutil

LOGGER = logging.getLogger(__name__)

# Well-known Windows Security Identifiers (doc lap ngon ngu Windows EN/VI).
SID_SYSTEM = "*S-1-5-18"
SID_ADMINISTRATORS = "*S-1-5-32-544"
SID_AUTHENTICATED_USERS = "*S-1-5-11"

# Co DPAPI: cam hien hop thoai UI (Session 0 khong co desktop) va pham vi may cuc bo.
CRYPTPROTECT_UI_FORBIDDEN = 0x01
CRYPTPROTECT_LOCAL_MACHINE = 0x04

LOCAL_IPC_HOST = "127.0.0.1"
LOCAL_IPC_PORT = 47800
LOCAL_TOKEN_ENV_VAR = "OGK_LOCAL_TOKEN"
DEFAULT_SERVICE_NAME = "OGKAgent"

_SAFE_INTERFACE_RE = re.compile(r"^[A-Za-z0-9 _.\-()]{1,128}$")
_SAFE_SERVICE_RE = re.compile(r"^[A-Za-z0-9_\-.]{1,64}$")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

CommandRunner = Callable[[Sequence[str]], subprocess.CompletedProcess[str]]


def _default_command_runner(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    """Chay lenh he thong bang danh sach tham so (KHONG dung shell=True de chong injection)."""
    return subprocess.run(
        list(args),
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )


def get_data_dir(override: Path | None = None) -> Path:
    """Tra ve thu muc luu tru cuc bo cua OGK-Agent (mac dinh ``%PROGRAMDATA%\\OGK``)."""
    if override is not None:
        target = Path(override)
    else:
        env_dir = os.environ.get("OGK_DATA_DIR", "").strip()
        if env_dir:
            target = Path(env_dir)
        else:
            program_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
            target = Path(program_data) / "OGK"
    target.mkdir(parents=True, exist_ok=True)
    return target


def get_local_token_path(data_dir: Path) -> Path:
    """Duong dan tep luu token xac thuc Local IPC giua Service va Tray UI."""
    return data_dir / "local_ipc.token"


# ----------------------------------------------------------------------
# 1. Windows DPAPI (khong hardcode secret/khoa, bao ve du lieu tai cho)
# ----------------------------------------------------------------------


class _DataBlob(ctypes.Structure):
    """Cau truc DATA_BLOB cua Win32 CryptoAPI (CryptProtectData/CryptUnprotectData)."""

    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _make_blob(data: bytes) -> tuple[_DataBlob, ctypes.Array[ctypes.c_char]]:
    """Chuyen bytes sang DATA_BLOB giu tham chieu buffer tranh bi GC thu hoi."""
    buf = ctypes.create_string_buffer(data, len(data))
    return _DataBlob(len(data), buf), buf


def dpapi_protect(
    data: bytes,
    *,
    local_machine: bool = True,
    entropy: bytes | None = None,
    description: str = "OGKAgentSecret",
) -> bytes:
    """Ma hoa du lieu nhay cam bang Windows DPAPI.

    Ly do bao mat: Theo AGENTS.md (#8) va F5, tuyet doi khong hardcode khoa ma hoa
    hoac luu token dang van ban thuan tren dia. DPAPI uy thac viec quan ly khoa cho
    he dieu hanh Windows (va dung co CRYPTPROTECT_UI_FORBIDDEN de chay an toan trong
    Session 0 ma khong bao gio tre hop thoai).
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data phai la bytes")
    raw = bytes(data)
    if not raw:
        raise ValueError("Du lieu can bao ve DPAPI khong duoc rong")
    if sys.platform != "win32":
        return raw

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, _in_buf = _make_blob(raw)
    out_blob = _DataBlob()

    entropy_ptr = None
    _entropy_buf = None
    if entropy:
        ent_blob, _entropy_buf = _make_blob(entropy)
        entropy_ptr = ctypes.byref(ent_blob)

    flags = CRYPTPROTECT_UI_FORBIDDEN
    if local_machine:
        flags |= CRYPTPROTECT_LOCAL_MACHINE

    ok = crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        description,
        entropy_ptr,
        None,
        None,
        flags,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"Windows DPAPI CryptProtectData that bai (err={ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def dpapi_unprotect(
    blob: bytes,
    *,
    entropy: bytes | None = None,
) -> bytes:
    """Giai ma du lieu da duoc bao ve bang ``dpapi_protect``.

    Ly do bao mat: Chi he dieu hanh tren cung may (hoac cung tai khoan nguoi dung)
    moi co the giai ma khoi du lieu DPAPI, ngan sao chep tep token sang may khac.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise TypeError("blob phai la bytes")
    raw = bytes(blob)
    if sys.platform != "win32":
        return raw

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob, _in_buf = _make_blob(raw)
    out_blob = _DataBlob()

    entropy_ptr = None
    _entropy_buf = None
    if entropy:
        ent_blob, _entropy_buf = _make_blob(entropy)
        entropy_ptr = ctypes.byref(ent_blob)

    ok = crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        None,
        entropy_ptr,
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise OSError(f"Windows DPAPI CryptUnprotectData that bai (err={ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def save_protected_secret(
    path: Path,
    secret: bytes,
    *,
    local_machine: bool = True,
    entropy: bytes | None = None,
) -> None:
    """Ma hoa secret bang DPAPI va ghi ra tep dang base64."""
    path.parent.mkdir(parents=True, exist_ok=True)
    protected = dpapi_protect(secret, local_machine=local_machine, entropy=entropy)
    path.write_bytes(base64.b64encode(protected))
    if sys.platform != "win32":
        os.chmod(path, 0o600)


def load_protected_secret(path: Path, *, entropy: bytes | None = None) -> bytes:
    """Doc va giai ma tep secret da luu bang ``save_protected_secret``."""
    encoded = path.read_bytes().strip()
    protected = base64.b64decode(encoded)
    return dpapi_unprotect(protected, entropy=entropy)


# ----------------------------------------------------------------------
# 2. Local IPC Token & xac thuc chong timing attack
# ----------------------------------------------------------------------


def verify_local_token(expected: str, provided: str | None) -> bool:
    """So sanh token Local IPC theo thoi gian hang so.

    Ly do bao mat: Dung ``hmac.compare_digest`` de chong tan cong do kenh phu
    thoi gian (timing side-channel) va tu choi token rong hoac chua khoang trang.
    """
    if not expected or not provided or not isinstance(provided, str):
        return False
    if any(ch.isspace() for ch in provided):
        return False
    return hmac.compare_digest(expected.encode("utf-8"), provided.encode("utf-8"))


def load_or_create_local_token(
    data_dir: Path,
    *,
    env_var: str = LOCAL_TOKEN_ENV_VAR,
) -> str:
    """Nap token Local IPC tu bien moi truong hoac tao moi 32-byte ngau nhien.

    Ly do bao mat: Khong bao gio hardcode token IPC trong ma nguon; uu tien bien
    moi truong (khop voi Tray UI cua Tuan), neu khong co thi sinh token ngau nhien
    bang ``secrets.token_urlsafe(32)`` va luu tai tep chi co quyen doc han che.
    """
    env_token = os.environ.get(env_var, "").strip()
    if env_token and not any(ch.isspace() for ch in env_token):
        return env_token

    token_path = get_local_token_path(data_dir)
    if token_path.exists():
        stored = token_path.read_text(encoding="utf-8").strip()
        if stored and not any(ch.isspace() for ch in stored):
            return stored

    token = secrets.token_urlsafe(32)
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token_path.write_text(token, encoding="utf-8")
    if sys.platform != "win32":
        os.chmod(token_path, 0o600)
    LOGGER.info("[L1][agent ] Generated new local IPC token at %s", token_path)
    return token


# ----------------------------------------------------------------------
# 3. Quyen ACL thu muc ProgramData & Service Recovery (SCM)
# ----------------------------------------------------------------------


def apply_admin_only_acl(
    path: Path,
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Dat ACL chi cho ``SYSTEM`` va ``Administrators`` toan quyen tren thu muc/tep.

    Ly do bao mat: Tai khoan cua tre la Standard User (F5). Xoa ke thua ACL
    (``/inheritance:r``) va chi cap quyen cho SID SYSTEM + Administrators giup ngan
    tre sua hoac xoa SQLite cache chinh sach, hang doi su kien va tep khoa DPAPI.
    """
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    is_dir = path.is_dir()
    perm = "(OI)(CI)F" if is_dir else "F"
    cmd = [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"{SID_SYSTEM}:{perm}",
        f"{SID_ADMINISTRATORS}:{perm}",
    ]
    res = exec_fn(cmd)
    if res.returncode != 0:
        LOGGER.warning(
            "[L1][agent ] Failed to apply admin-only ACL on %s: %s",
            path,
            (res.stderr or res.stdout).strip(),
        )
        return False
    LOGGER.info("[L1][agent ] Applied SYSTEM/Administrators-only ACL on %s", path)
    return True


def apply_local_token_acl(
    token_path: Path,
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Dat ACL cho tep token IPC: SYSTEM/Admin toan quyen, Authenticated Users chi doc.

    Ly do bao mat: Tray UI chay duoi quyen Standard User can doc token de goi
    ``127.0.0.1:47800``, nhung khong duoc phep ghi de hay gia mao tep token.
    """
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    cmd = [
        "icacls",
        str(token_path),
        "/inheritance:r",
        "/grant:r",
        f"{SID_SYSTEM}:F",
        f"{SID_ADMINISTRATORS}:F",
        f"{SID_AUTHENTICATED_USERS}:R",
    ]
    res = exec_fn(cmd)
    if res.returncode != 0:
        LOGGER.warning(
            "[L1][agent ] Failed to apply read-only user ACL on %s: %s",
            token_path,
            (res.stderr or res.stdout).strip(),
        )
        return False
    LOGGER.info("[L1][agent ] Applied restricted read-only ACL on local token %s", token_path)
    return True


def configure_service_recovery(
    service_name: str = DEFAULT_SERVICE_NAME,
    *,
    restart_delay_ms: int = 5000,
    reset_period_sec: int = 86400,
    runner: CommandRunner | None = None,
) -> bool:
    """Cau hinh Service Recovery Options (``sc.exe failure``) cho Windows Service.

    Ly do bao mat & chiu loi (M5): Khi dich vu bi ket thuc bat ngo, Windows SCM se
    tu dong khoi dong lai trong ``restart_delay_ms`` mili-giay (mac dinh 5 giay)
    ma khong can dung bat ky ky thuat an tien trinh hay rootkit nao (NT1).
    """
    if not _SAFE_SERVICE_RE.fullmatch(service_name):
        raise ValueError(f"Ten service khong hop le: {service_name!r}")
    if restart_delay_ms < 1000 or reset_period_sec < 60:
        raise ValueError("Tham so recovery phai >= 1000ms va reset >= 60s")
    if sys.platform != "win32" and runner is None:
        return True

    exec_fn = runner or _default_command_runner
    actions = (
        f"restart/{restart_delay_ms}/restart/{restart_delay_ms}/restart/{restart_delay_ms * 2}"
    )
    res_fail = exec_fn(
        [
            "sc.exe",
            "failure",
            service_name,
            f"reset= {reset_period_sec}",
            f"actions= {actions}",
        ]
    )
    if res_fail.returncode != 0:
        LOGGER.warning(
            "[L1][agent ] Failed to configure SCM failure actions for %s: %s",
            service_name,
            (res_fail.stderr or res_fail.stdout).strip(),
        )
        return False

    res_flag = exec_fn(["sc.exe", "failureflag", service_name, "1"])
    if res_flag.returncode != 0:
        LOGGER.warning(
            "[L1][agent ] Failed to enable SCM failureflag for %s: %s",
            service_name,
            (res_flag.stderr or res_flag.stdout).strip(),
        )
        return False

    LOGGER.info(
        "[L1][agent ] Configured Windows SCM recovery for %s (restart every %dms)",
        service_name,
        restart_delay_ms,
    )
    return True


# ----------------------------------------------------------------------
# 4. Dinh danh thiet bi, dac quyen, phien nguoi dung va khoa man hinh
# ----------------------------------------------------------------------


def get_device_fingerprint() -> str:
    """Tao ma dinh danh thiet bi on dinh (SHA-256 hex) cho buoc ghep doi ``/enroll``.

    Ly do bao mat: Bam ``MachineGuid`` (hoac hostname + MAC) bang SHA-256 voi tien
    to rieng de dinh danh thiet bi ma khong lo thong tin phan cung tho len Server.
    """
    machine_guid = ""
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Cryptography",
            ) as key:
                value, _ = winreg.QueryValueEx(key, "MachineGuid")
                machine_guid = str(value).strip()
        except OSError:
            machine_guid = ""

    raw_id = machine_guid or f"{socket.gethostname()}:{uuid.getnode()}"
    return hashlib.sha256(f"ogk-device-v1:{raw_id}".encode()).hexdigest()


def is_current_process_admin() -> bool:
    """Kiem tra tien trinh hien tai co dang chay voi quyen Administrator/SYSTEM khong."""
    if sys.platform != "win32":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False


def get_active_console_session_id() -> int | None:
    """Tra ve SessionId cua phien nguoi dung tuong tac dang hoat dong (neu co)."""
    if sys.platform != "win32":
        return None
    try:
        import win32ts  # type: ignore[import-untyped]

        for session in win32ts.WTSEnumerateSessions(win32ts.WTS_CURRENT_SERVER_HANDLE):
            session_id = int(session["SessionId"])
            state = int(session["State"])
            if session_id > 0 and state == win32ts.WTSActive:
                return session_id
        return None
    except Exception:  # noqa: BLE001 - fallback an toan khi thieu pywin32/WTS
        kernel32 = ctypes.windll.kernel32
        sid = int(kernel32.WTSGetActiveConsoleSessionId())
        if sid in (0, 0xFFFFFFFF):
            return None
        return sid


def is_interactive_user_logged_in() -> bool:
    """Tra ve True neu co phien Windows nguoi dung tuong tac dang dang nhap."""
    return get_active_console_session_id() is not None


def is_workstation_locked() -> bool:
    """Kiem tra man hinh Windows hien dang o trang thai khoa hay khong.

    Hoat dong an toan tu ca Session 0 (Service) lan phien nguoi dung thuong:
    - Kiem tra tien trinh ``LogonUI.exe`` (xuat hien khi man hinh dang khoa tren Win10/11).
    - Bo sung kiem tra ``OpenInputDesktop`` khi chay trong phien nguoi dung.
    """
    if sys.platform != "win32":
        return False

    try:
        for proc in psutil.process_iter(["name"]):
            name = (proc.info.get("name") or "").lower()
            if name == "logonui.exe":
                return True
    except (psutil.Error, OSError):
        pass

    try:
        user32 = ctypes.windll.user32
        desktop = user32.OpenInputDesktop(0, False, 0x0001)  # DESKTOP_READOBJECTS
        if desktop:
            user32.CloseDesktop(desktop)
            return False
    except OSError:
        pass
    return False


def get_idle_seconds_local() -> float:
    """Do so giay khong thao tac chuot/phim trong phien nguoi dung hien tai.

    Chi doc moc thoi gian tu ``GetLastInputInfo``, TUYET DOI khong doc noi dung phim (NT2).
    """
    if sys.platform != "win32":
        return 0.0

    class _LastInputInfo(ctypes.Structure):
        _fields_ = [
            ("cbSize", ctypes.wintypes.UINT),
            ("dwTime", ctypes.wintypes.DWORD),
        ]

    info = _LastInputInfo()
    info.cbSize = ctypes.sizeof(info)
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    user32.GetLastInputInfo.argtypes = [ctypes.POINTER(_LastInputInfo)]
    user32.GetLastInputInfo.restype = ctypes.wintypes.BOOL
    kernel32.GetTickCount.argtypes = []
    kernel32.GetTickCount.restype = ctypes.wintypes.DWORD

    if not user32.GetLastInputInfo(ctypes.byref(info)):
        return 0.0
    elapsed_ms = (kernel32.GetTickCount() - info.dwTime) & 0xFFFFFFFF
    return elapsed_ms / 1000.0


def lock_active_session() -> bool:
    """Khoa man hinh phien lam viec hien tai theo co che chuan cua Windows.

    Nguyen tac NT6: Chi dung API khoa chuan cua Windows (``LockWorkStation`` trong
    phien user hoac ``WTSDisconnectSession`` tu Session 0) de KHONG bao gio chan
    tinh nang truy cap khan cap/tro nang cua he dieu hanh.
    """
    if sys.platform != "win32":
        LOGGER.info("[L3][agent ] Non-Windows platform; simulated workstation lock")
        return True

    # Thu khoa truc tiep neu dang chay trong phien nguoi dung (dev mode).
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.LockWorkStation.argtypes = []
        user32.LockWorkStation.restype = ctypes.wintypes.BOOL
        if user32.LockWorkStation():
            LOGGER.info("[L3][agent ] Workstation locked via LockWorkStation()")
            return True
    except OSError:
        pass

    # Khi chay duoi Windows Service (Session 0), ngat phien console de dua ve man hinh khoa.
    try:
        import win32ts  # type: ignore[import-untyped]

        session_id = get_active_console_session_id()
        if session_id is not None:
            win32ts.WTSDisconnectSession(
                win32ts.WTS_CURRENT_SERVER_HANDLE,
                session_id,
                False,
            )
            LOGGER.info(
                "[L3][agent ] Session %d locked via WTSDisconnectSession()",
                session_id,
            )
            return True
    except Exception:  # noqa: BLE001
        LOGGER.warning("[L3][agent ] Unable to lock workstation directly from current session")
    return False


# ----------------------------------------------------------------------
# 5. Quan ly va bao ve cau hinh DNS card mang (M3 - chong doi DNS 8.8.8.8)
# ----------------------------------------------------------------------


def _validate_interface_name(interface_name: str) -> str:
    """Kiem tra ten card mang hop le truoc khi truyen vao netsh."""
    cleaned = interface_name.strip()
    if not _SAFE_INTERFACE_RE.fullmatch(cleaned):
        raise ValueError(f"Ten card mang khong hop le: {interface_name!r}")
    return cleaned


def get_interface_dns_servers(
    interface_name: str,
    *,
    runner: CommandRunner | None = None,
) -> list[str]:
    """Doc danh sach may chu DNS IPv4 hien tai cua mot card mang Windows."""
    iface = _validate_interface_name(interface_name)
    if sys.platform != "win32" and runner is None:
        return []
    exec_fn = runner or _default_command_runner
    res = exec_fn(["netsh", "interface", "ipv4", "show", "dnsservers", f"name={iface}"])
    if res.returncode != 0:
        LOGGER.warning(
            "[L3][agent ] Failed to query DNS for interface %s: %s",
            iface,
            (res.stderr or res.stdout).strip(),
        )
        return []
    return _IPV4_RE.findall(res.stdout)


def set_interface_dns(
    interface_name: str,
    dns_ip: str = "127.0.0.1",
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Dat may chu DNS tinh cho card mang ve OGK DNS Proxy (mac dinh ``127.0.0.1``)."""
    iface = _validate_interface_name(interface_name)
    if not _IPV4_RE.fullmatch(dns_ip.strip()):
        raise ValueError(f"Dia chi DNS IPv4 khong hop le: {dns_ip!r}")
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    res = exec_fn(
        [
            "netsh",
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            f"name={iface}",
            "static",
            dns_ip.strip(),
            "primary",
            "validate=no",
        ]
    )
    if res.returncode != 0:
        LOGGER.warning(
            "[L3][agent ] Failed to set DNS %s on %s: %s",
            dns_ip,
            iface,
            (res.stderr or res.stdout).strip(),
        )
        return False
    LOGGER.info("[L3][agent ] Configured DNS of interface %s -> %s", iface, dns_ip)
    return True


def restore_interface_dns_dhcp(
    interface_name: str,
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Khoi phuc cau hinh DNS tu dong (DHCP) cho card mang khi Agent dung."""
    iface = _validate_interface_name(interface_name)
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    res = exec_fn(
        [
            "netsh",
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            f"name={iface}",
            "dhcp",
        ]
    )
    if res.returncode != 0:
        LOGGER.warning(
            "[L3][agent ] Failed to restore DHCP DNS on %s: %s",
            iface,
            (res.stderr or res.stdout).strip(),
        )
        return False
    LOGGER.info("[L3][agent ] Restored DHCP DNS on interface %s", iface)
    return True


def ensure_loopback_dns(
    interface_name: str,
    expected_dns: str = "127.0.0.1",
    *,
    runner: CommandRunner | None = None,
) -> tuple[bool, list[str]]:
    """Kiem tra va tu khoi phuc DNS card mang neu bi doi thu cong (M3 - chong 8.8.8.8).

    Tra ve ``(tampered_and_restored, observed_dns_list)``:
    - ``tampered_and_restored == False`` neu DNS dang khop dung ``expected_dns``.
    - ``tampered_and_restored == True`` neu phat hien bi doi (vi du sang ``8.8.8.8``)
      va da goi ``set_interface_dns`` de dua ve ``expected_dns``.
    """
    current = get_interface_dns_servers(interface_name, runner=runner)
    if current == [expected_dns]:
        return False, current

    LOGGER.warning(
        "[L3][agent ] DNS setting drift detected on %s (observed=%s); restoring %s",
        interface_name,
        current,
        expected_dns,
    )
    restored = set_interface_dns(interface_name, expected_dns, runner=runner)
    return restored, current


def is_tray_process_running(
    process_iter_fn: Callable[[Sequence[str]], Any] = psutil.process_iter,
) -> bool:
    """Kiem tra tien trinh Tray UI cua OGK co dang chay trong he thong khong (NT1)."""
    try:
        for proc in process_iter_fn(["name", "cmdline"]):
            info = proc.info if hasattr(proc, "info") else proc
            name = str(info.get("name") or "").lower()
            if name in ("ogk-tray.exe", "ogk_tray.exe"):
                return True
            cmdline = info.get("cmdline") or []
            if isinstance(cmdline, (list, tuple)):
                joined = " ".join(str(part).lower() for part in cmdline)
                if "agent.tray" in joined:
                    return True
    except (psutil.Error, OSError):
        return False
    return False

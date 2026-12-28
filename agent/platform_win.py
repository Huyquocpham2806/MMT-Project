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
import ipaddress
import logging
import ntpath
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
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
    local_machine: bool = False,
    entropy: bytes | None = None,
    description: str = "OGKAgentSecret",
) -> bytes:
    """Ma hoa du lieu nhay cam bang Windows DPAPI.

    Ly do bao mat: Theo AGENTS.md (#8) va F5, tuyet doi khong hardcode khoa ma hoa
    hoac luu token dang van ban thuan tren dia. Mac dinh dung User-scope DPAPI
    (``local_machine=False``) ket hop ``CRYPTPROTECT_UI_FORBIDDEN`` de khi chay duoi
    quyen LocalSystem chi duy nhat SYSTEM moi giai ma duoc (ngan Standard User goi
    ``CryptUnprotectData`` du co doc duoc tep).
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
    local_machine: bool = False,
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


def _is_trusted_logonui_process(info: dict[str, Any]) -> bool:
    """Xac minh tien trinh LogonUI.exe that su thuoc System32 va chay duoi quyen SYSTEM.

    Ly do bao mat: Chong ky thuat Standard User doi ten app bat ky thanh ``LogonUI.exe``
    de danh lua ``is_workstation_locked()`` nham dong bang dem gio va tat khoa man hinh.
    """
    name = str(info.get("name") or "").strip().lower()
    if name != "logonui.exe":
        return False
    exe_raw = info.get("exe")
    if not exe_raw:
        return False
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    if sys.platform == "win32":
        try:
            resolved = str(Path(str(exe_raw)).resolve(strict=False))
        except OSError:
            resolved = str(exe_raw)
        norm_exe = os.path.normcase(os.path.normpath(resolved))
        expected_exe = os.path.normcase(
            os.path.normpath(os.path.join(sys_root, "System32", "logonui.exe"))
        )
    else:
        norm_exe = ntpath.normcase(ntpath.normpath(str(exe_raw)))
        expected_exe = ntpath.normcase(
            ntpath.normpath(ntpath.join(sys_root, "System32", "logonui.exe"))
        )
    if norm_exe != expected_exe:
        return False

    username = str(info.get("username") or "").strip().lower()
    return username in ("nt authority\\system", "system") or username.endswith("\\system")


class _WTSInfoExLevel1W(ctypes.Structure):
    """Cau truc WTSINFOEX_LEVEL1_W dung layout SDK Windows (bao gom LARGE_INTEGER 8-byte)."""

    _fields_ = [
        ("SessionId", ctypes.c_uint32),
        ("SessionState", ctypes.c_int32),
        ("SessionFlags", ctypes.c_int32),
        ("WinStationName", ctypes.c_uint16 * 33),
        ("UserName", ctypes.c_uint16 * 21),
        ("DomainName", ctypes.c_uint16 * 18),
        ("LogonTime", ctypes.c_int64),
        ("ConnectTime", ctypes.c_int64),
        ("DisconnectTime", ctypes.c_int64),
        ("LastInputTime", ctypes.c_int64),
        ("CurrentTime", ctypes.c_int64),
        ("IncomingBytes", ctypes.c_uint32),
        ("OutgoingBytes", ctypes.c_uint32),
        ("IncomingFrames", ctypes.c_uint32),
        ("OutgoingFrames", ctypes.c_uint32),
        ("IncomingCompressedBytes", ctypes.c_uint32),
        ("OutgoingCompressedBytes", ctypes.c_uint32),
    ]


class _WTSInfoExLevelW(ctypes.Union):
    """Union WTSINFOEX_LEVEL_W ben trong WTSINFOEXW."""

    _fields_ = [("WTSInfoExLevel1", _WTSInfoExLevel1W)]


class _WTSInfoExW(ctypes.Structure):
    """Cau truc WTSINFOEXW chuan Win32 de tu dong can padding 4 byte tren Windows 64-bit.

    Ly do sua loi: Tren Windows 64-bit, ``Data`` duoc can le 8 byte (offset 8) vi chua
    ``LARGE_INTEGER``, nen ``SessionFlags`` nam o offset 16 (offset 12 la ``SessionState``,
    co gia tri 0 = ``WTSActive`` khi man hinh dang mo). Doc sai offset 12 khien ham luon
    tuong man hinh dang khoa, lam tat ca che do khoa lap 3s lan bo dem gio.
    """

    _fields_ = [
        ("Level", ctypes.c_uint32),
        ("Data", _WTSInfoExLevelW),
    ]


_WTS_SESSION_FLAGS_OFFSET = _WTSInfoExW.Data.offset + _WTSInfoExLevel1W.SessionFlags.offset


def _parse_wts_info_ex_locked(raw_bytes: bytes) -> bool | None:
    """Giai ma buffer WTSINFOEXW -> True (LOCK), False (UNLOCK), hoac None."""
    if len(raw_bytes) < _WTS_SESSION_FLAGS_OFFSET + 4:
        return None
    if len(raw_bytes) >= ctypes.sizeof(_WTSInfoExW):
        info = _WTSInfoExW.from_buffer_copy(raw_bytes)
        if info.Level != 1:
            return None
        session_flags = int(info.Data.WTSInfoExLevel1.SessionFlags)
    else:
        level = int.from_bytes(raw_bytes[0:4], "little", signed=False)
        if level != 1:
            return None
        session_flags = int.from_bytes(
            raw_bytes[_WTS_SESSION_FLAGS_OFFSET : _WTS_SESSION_FLAGS_OFFSET + 4],
            "little",
            signed=True,
        )
    if session_flags == 0:  # WTS_SESSIONSTATE_LOCK (Win8/10/11)
        return True
    if session_flags == 1:  # WTS_SESSIONSTATE_UNLOCK
        return False
    return None


def _query_wts_session_locked(session_id: int) -> bool | None:
    """Tra cuu trang thai khoa phien Windows truc tiep qua WTSQuerySessionInformation.

    Tra ve ``True`` (dang khoa), ``False`` (dang mo) hoac ``None`` neu API khong kha dung.
    Tren Windows 8/10/11: ``WTSSessionInfoEx (25)`` -> ``SessionFlags == 0`` la LOCK,
    ``1`` la UNLOCK.
    """
    if sys.platform != "win32":
        return None
    try:
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        buf = ctypes.c_void_p()
        returned = ctypes.wintypes.DWORD(0)
        # WTSSessionInfoEx = 25; WTS_CURRENT_SERVER_HANDLE = 0
        ok = wtsapi32.WTSQuerySessionInformationW(
            ctypes.c_void_p(0),
            ctypes.wintypes.DWORD(session_id),
            ctypes.c_int(25),
            ctypes.byref(buf),
            ctypes.byref(returned),
        )
        if not ok or not buf.value:
            return None
        try:
            read_len = min(int(returned.value), ctypes.sizeof(_WTSInfoExW))
            if read_len < _WTS_SESSION_FLAGS_OFFSET + 4:
                return None
            raw_bytes = ctypes.string_at(buf.value, read_len)
            return _parse_wts_info_ex_locked(raw_bytes)
        finally:
            wtsapi32.WTSFreeMemory(buf)
    except OSError:
        return None


def is_workstation_locked(
    *,
    process_iter_fn: Callable[[Sequence[str]], Any] | None = None,
    wts_lock_query_fn: Callable[[int], bool | None] | None = None,
    active_session_fn: Callable[[], int | None] | None = None,
) -> bool:
    """Kiem tra man hinh Windows hien dang o trang thai khoa hay khong.

    Ly do bao mat:
    1. Uu tien truy van truc tiep nhan Windows qua ``WTSQuerySessionInformation``
       (``WTSSessionInfoEx``) de Standard User KHONG the gia mao.
    2. Du phong kiem tra ``LogonUI.exe`` bat buoc dung duong dan ``System32\\LogonUI.exe``
       va chu so huu ``NT AUTHORITY\\SYSTEM`` (ngan gia mao ten tien trinh).
    """
    if sys.platform != "win32" and process_iter_fn is None and wts_lock_query_fn is None:
        return False

    sid_fn = active_session_fn or get_active_console_session_id
    wts_fn = wts_lock_query_fn or _query_wts_session_locked
    session_id = sid_fn()
    if session_id is not None:
        wts_locked = wts_fn(session_id)
        if wts_locked is not None:
            return wts_locked

    iter_fn = process_iter_fn or psutil.process_iter
    try:
        for proc in iter_fn(["name", "exe", "username"]):
            info = proc.info if hasattr(proc, "info") else proc
            if isinstance(info, dict) and _is_trusted_logonui_process(info):
                return True
    except (psutil.Error, OSError):
        pass

    if sys.platform == "win32" and process_iter_fn is None:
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


def get_foreground_process_pid() -> int | None:
    """Lay PID cua dung 1 ung dung dang hien o cua so chinh (foreground) tren Windows.

    Nguyen tac quyen rieng tu (AGENTS.md #1 / NT2):
    Chi doc PID so nguyen qua ``GetForegroundWindow`` + ``GetWindowThreadProcessId``,
    TUYET DOI KHONG goi ``GetWindowText`` hay doc tieu de cua so / noi dung man hinh.
    """
    if sys.platform != "win32":
        return None
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.GetForegroundWindow.argtypes = []
        user32.GetForegroundWindow.restype = ctypes.wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [
            ctypes.wintypes.HWND,
            ctypes.POINTER(ctypes.wintypes.DWORD),
        ]
        user32.GetWindowThreadProcessId.restype = ctypes.wintypes.DWORD

        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = ctypes.wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None

        # Neu cua so chinh la khung UWP (ApplicationFrameHost.exe), tim PID tien trinh con thuc su.
        try:
            proc_name = psutil.Process(int(pid.value)).name().strip().lower()
        except (psutil.Error, OSError):
            proc_name = ""
        if proc_name == "applicationframehost.exe":
            child_pids: list[int] = []
            enum_cb_type = ctypes.WINFUNCTYPE(
                ctypes.wintypes.BOOL, ctypes.wintypes.HWND, ctypes.wintypes.LPARAM
            )

            def _cb(child_hwnd: int, _lparam: int) -> bool:
                cpid = ctypes.wintypes.DWORD(0)
                user32.GetWindowThreadProcessId(child_hwnd, ctypes.byref(cpid))
                if cpid.value and cpid.value != pid.value:
                    child_pids.append(int(cpid.value))
                    return False
                return True

            user32.EnumChildWindows(hwnd, enum_cb_type(_cb), 0)
            if child_pids:
                return child_pids[0]

        return int(pid.value)
    except OSError:
        return None


def install_windows_close_handler(on_close: Callable[[], None]) -> Any:
    """Bat su kien dong cua so Console Windows (nut X / logoff / shutdown) de don DNS sach se."""
    if sys.platform != "win32":
        return None
    try:
        handler_type = ctypes.WINFUNCTYPE(ctypes.wintypes.BOOL, ctypes.wintypes.DWORD)

        def _handler(ctrl_type: int) -> bool:
            # 0=CTRL_C, 1=CTRL_BREAK, 2=CTRL_CLOSE (nut X), 5=LOGOFF, 6=SHUTDOWN
            if ctrl_type in (0, 1, 2, 5, 6):
                try:
                    on_close()
                except Exception:  # noqa: BLE001
                    LOGGER.debug("[L0][agent ] Console close handler raised error")
                return ctrl_type in (2, 5, 6)
            return False

        cb = handler_type(_handler)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.SetConsoleCtrlHandler.argtypes = [handler_type, ctypes.wintypes.BOOL]
        kernel32.SetConsoleCtrlHandler.restype = ctypes.wintypes.BOOL
        if kernel32.SetConsoleCtrlHandler(cb, True):
            return cb
    except OSError:
        return None
    return None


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


def get_active_network_interfaces() -> list[str]:
    """Liet ke tat ca card mang dang hoat dong (Wi-Fi, Ethernet, USB Tethering...) tru loopback."""
    active: list[str] = []
    try:
        for name, stats in psutil.net_if_stats().items():
            lowered = name.lower()
            if not stats.isup or "loopback" in lowered:
                continue
            if _SAFE_INTERFACE_RE.fullmatch(name.strip()):
                active.append(name.strip())
    except OSError:
        pass
    return active


def set_interface_dns_ipv6(
    interface_name: str,
    dns_ip: str = "::1",
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Dat may chu DNS IPv6 ve loopback ``::1`` de chong vuot loc qua ISP IPv6 DNS (M3)."""
    iface = _validate_interface_name(interface_name)
    cleaned_ip = dns_ip.strip()
    if cleaned_ip not in ("::1", "0:0:0:0:0:0:0:1"):
        raise ValueError(f"Dia chi DNS IPv6 loopback khong hop le: {dns_ip!r}")
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    res = exec_fn(
        [
            "netsh",
            "interface",
            "ipv6",
            "set",
            "dnsservers",
            f"name={iface}",
            "static",
            cleaned_ip,
            "primary",
            "validate=no",
        ]
    )
    if res.returncode != 0:
        LOGGER.warning(
            "[L3][agent ] Failed to set IPv6 DNS %s on %s: %s",
            cleaned_ip,
            iface,
            (res.stderr or res.stdout).strip(),
        )
        return False
    LOGGER.info("[L3][agent ] Configured IPv6 DNS of interface %s -> %s", iface, cleaned_ip)
    return True


def restore_interface_dns_dhcp_ipv6(
    interface_name: str,
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Khoi phuc cau hinh DNS IPv6 tu dong (DHCPv6/RA) khi Agent dung."""
    iface = _validate_interface_name(interface_name)
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    res = exec_fn(
        [
            "netsh",
            "interface",
            "ipv6",
            "set",
            "dnsservers",
            f"name={iface}",
            "dhcp",
        ]
    )
    return res.returncode == 0


def flush_dns_cache(*, runner: CommandRunner | None = None) -> bool:
    """Xoa bo dem DNS cua Windows (``DnsFlushResolverCache`` / ``ipconfig /flushdns``).

    Ly do bao mat (L2/M3): Ngay sau khi phu huynh them ten mien chan moi, xoa cache DNS
    cua Windows giup ten mien moi bi chan co hieu luc tuc thi ma khong doi het TTL cu.
    """
    if runner is not None:
        res = runner(["ipconfig", "/flushdns"])
        return res.returncode == 0
    if sys.platform != "win32":
        return True
    try:
        dnsapi = ctypes.WinDLL("dnsapi", use_last_error=True)
        dnsapi.DnsFlushResolverCache.restype = ctypes.wintypes.BOOL
        if dnsapi.DnsFlushResolverCache():
            LOGGER.info("[L2][agent ] Flushed Windows DNS resolver cache")
            return True
    except OSError:
        pass
    res = _default_command_runner(["ipconfig", "/flushdns"])
    return res.returncode == 0


def ensure_loopback_dns(
    interface_name: str,
    expected_dns: str = "127.0.0.1",
    *,
    enforce_ipv6: bool = False,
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
        if enforce_ipv6:
            set_interface_dns_ipv6(interface_name, "::1", runner=runner)
        return False, current

    LOGGER.warning(
        "[L3][agent ] DNS setting drift detected on %s (observed=%s); restoring %s",
        interface_name,
        current,
        expected_dns,
    )
    restored = set_interface_dns(interface_name, expected_dns, runner=runner)
    if enforce_ipv6:
        set_interface_dns_ipv6(interface_name, "::1", runner=runner)
    return restored, current


def ensure_all_interfaces_loopback_dns(
    interfaces: Sequence[str] | None = None,
    *,
    expected_dns: str = "127.0.0.1",
    enforce_ipv6: bool = True,
    runner: CommandRunner | None = None,
) -> dict[str, bool]:
    """Bao ve dong thoi TAT CA cac card mang dang bat (Wi-Fi, Ethernet, USB Tethering)."""
    targets = list(interfaces) if interfaces is not None else get_active_network_interfaces()
    results: dict[str, bool] = {}
    for iface in targets:
        try:
            restored, _ = ensure_loopback_dns(
                iface,
                expected_dns=expected_dns,
                enforce_ipv6=enforce_ipv6,
                runner=runner,
            )
            results[iface] = restored
        except ValueError:
            continue
    return results


# ----------------------------------------------------------------------
# 6. Gia co chong vuot loc DNS (DoH Registry, Firewall IPv6/DoH/DoT, hosts)
# ----------------------------------------------------------------------

_BROWSER_DOH_REG_KEYS: tuple[str, ...] = (
    r"HKLM\SOFTWARE\Policies\Google\Chrome",
    r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
    r"HKLM\SOFTWARE\Policies\CocCoc\Browser",
    r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
)
_FIREFOX_DOH_REG_KEY = r"HKLM\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"

_OGK_FIREWALL_RULES: tuple[tuple[str, list[str]], ...] = (
    (
        "OGK-DNS-Guard-Block-IPv6-DNS-UDP",
        [
            "protocol=UDP",
            "remoteport=53",
            "remoteip=2000::/3,fe80::/10,fc00::/7",
        ],
    ),
    (
        "OGK-DNS-Guard-Block-IPv6-DNS-TCP",
        [
            "protocol=TCP",
            "remoteport=53",
            "remoteip=2000::/3,fe80::/10,fc00::/7",
        ],
    ),
    (
        "OGK-DNS-Guard-Block-DoT-TCP853",
        ["protocol=TCP", "remoteport=853"],
    ),
    (
        "OGK-DNS-Guard-Block-DoQ-UDP853",
        ["protocol=UDP", "remoteport=853"],
    ),
    (
        "OGK-DNS-Guard-Block-Public-DoH-TCP443",
        [
            "protocol=TCP",
            "remoteport=443",
            (
                "remoteip=1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,"
                "208.67.222.222,208.67.220.220,94.140.14.14,94.140.15.15,"
                "2606:4700:4700::1111,2606:4700:4700::1001,"
                "2001:4860:4860::8888,2001:4860:4860::8844,2620:fe::fe,2620:fe::9"
            ),
        ],
    ),
    (
        "OGK-DNS-Guard-Block-Public-DoH-UDP443",
        [
            "protocol=UDP",
            "remoteport=443",
            (
                "remoteip=1.1.1.1,1.0.0.1,8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,"
                "208.67.222.222,208.67.220.220,94.140.14.14,94.140.15.15,"
                "2606:4700:4700::1111,2606:4700:4700::1001,"
                "2001:4860:4860::8888,2001:4860:4860::8844,2620:fe::fe,2620:fe::9"
            ),
        ],
    ),
    (
        "OGK-DNS-Guard-Block-Alt-IPv4-DNS",
        [
            "protocol=UDP",
            "remoteport=53",
            (
                "remoteip=8.8.8.8,8.8.4.4,9.9.9.9,149.112.112.112,"
                "208.67.222.222,208.67.220.220,94.140.14.14,94.140.15.15"
            ),
        ],
    ),
)

_HOSTS_BEGIN = "# BEGIN OGK MANAGED BLOCK"
_HOSTS_END = "# END OGK MANAGED BLOCK"
_TEMP_IP_BLOCK_RULE = "OGK-DNS-Guard-Cut-Blocked-IPs"
_temp_ip_block_lock = threading.Lock()
_temp_ip_block_timer: threading.Timer | None = None
_temp_blocked_domain_ips: dict[str, tuple[set[str], float]] = {}

_MIB_TCP_STATE_ESTAB = 5
_MIB_TCP_STATE_DELETE_TCB = 12


def _ipv4_dword_to_str(addr_dword: int) -> str:
    """Chuyen dia chi IPv4 dang Windows DWORD (network byte order) thanh chuoi dotted."""
    return socket.inet_ntoa(struct.pack("<I", int(addr_dword) & 0xFFFFFFFF))


def terminate_tcp_connections_to_ips(ips: Sequence[str]) -> int:
    """Ngat ngay cac ket noi TCP IPv4 dang ESTABLISHED toi cac IP cong khai bi chan.

    Ly do: Windows Firewall la stateful nen them luat chan moi KHONG ngat cac ket noi
    HTTP/2 (TCP/443) da mo san trong Chrome/Edge (vi du tab TikTok/YouTube vua mo).
    Goi ``iphlpapi.dll::GetTcpTable`` + ``SetTcpEntry(..., MIB_TCP_STATE_DELETE_TCB=12)``
    gui TCP RST cat dung cac ket noi toi IP bi chan ma KHONG dong trinh duyet va KHONG
    anh huong cac tab khac (hoc tap, dashboard, mang LAN).
    """
    if sys.platform != "win32":
        return 0
    target_ips: set[str] = set()
    for raw in ips:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if addr.version == 4 and addr.is_global:
            target_ips.add(str(addr))
    if not target_ips:
        return 0

    class _MibTcpRow(ctypes.Structure):
        _fields_ = [
            ("dwState", ctypes.c_uint32),
            ("dwLocalAddr", ctypes.c_uint32),
            ("dwLocalPort", ctypes.c_uint32),
            ("dwRemoteAddr", ctypes.c_uint32),
            ("dwRemotePort", ctypes.c_uint32),
        ]

    try:
        iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
        iphlpapi.GetTcpTable.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.wintypes.BOOL,
        ]
        iphlpapi.GetTcpTable.restype = ctypes.c_uint32
        iphlpapi.SetTcpEntry.argtypes = [ctypes.POINTER(_MibTcpRow)]
        iphlpapi.SetTcpEntry.restype = ctypes.c_uint32

        buf_size = ctypes.c_uint32(0)
        rc = iphlpapi.GetTcpTable(None, ctypes.byref(buf_size), False)
        if rc not in (0, 122) or buf_size.value < 4:  # 122 = ERROR_INSUFFICIENT_BUFFER
            return 0
        raw_buf = ctypes.create_string_buffer(buf_size.value + 1024)
        buf_size.value = len(raw_buf)
        rc = iphlpapi.GetTcpTable(raw_buf, ctypes.byref(buf_size), False)
        if rc != 0:
            return 0

        num_entries = struct.unpack_from("<I", raw_buf.raw, 0)[0]
        row_size = ctypes.sizeof(_MibTcpRow)
        max_rows = max(0, (buf_size.value - 4) // row_size)
        count = min(num_entries, max_rows)
        killed = 0
        for idx in range(count):
            offset = 4 + idx * row_size
            row = _MibTcpRow.from_buffer_copy(raw_buf.raw[offset : offset + row_size])
            if row.dwState != _MIB_TCP_STATE_ESTAB:
                continue
            remote_ip = _ipv4_dword_to_str(row.dwRemoteAddr)
            if remote_ip not in target_ips:
                continue
            row.dwState = _MIB_TCP_STATE_DELETE_TCB
            if iphlpapi.SetTcpEntry(ctypes.byref(row)) == 0:
                killed += 1
        if killed:
            LOGGER.info(
                "[L3][agent ] Terminated %d established TCP socket(s) to newly-blocked IP(s)",
                killed,
            )
        return killed
    except OSError as exc:
        LOGGER.warning("[L3][agent ] Unable to terminate active TCP sockets: %s", exc)
        return 0


def apply_browser_doh_disable(*, runner: CommandRunner | None = None) -> bool:
    """Tat DoH, BuiltInDnsClient va QUIC (HTTP/3) tren Chrome, Edge, Coc Coc, Brave, Firefox.

    Ly do bao mat (M3 / F-05): Ngan trinh duyet tu giai ma DNS qua cong 443 bo qua
    OGK DNS Proxy cuc bo ``127.0.0.1:53``, va giam tinh trang ket noi QUIC UDP/443 bam
    dai dai dang sau khi phu huynh vua bam chan lai trang web.
    """
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    ok_all = True
    for reg_key in _BROWSER_DOH_REG_KEYS:
        r1 = exec_fn(
            ["reg", "add", reg_key, "/v", "DnsOverHttpsMode", "/t", "REG_SZ", "/d", "off", "/f"]
        )
        r2 = exec_fn(
            [
                "reg",
                "add",
                reg_key,
                "/v",
                "BuiltInDnsClientEnabled",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ]
        )
        r3 = exec_fn(
            [
                "reg",
                "add",
                reg_key,
                "/v",
                "QuicAllowed",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ]
        )
        ok_all = ok_all and r1.returncode == 0 and r2.returncode == 0 and r3.returncode == 0
    rf1 = exec_fn(
        ["reg", "add", _FIREFOX_DOH_REG_KEY, "/v", "Enabled", "/t", "REG_DWORD", "/d", "0", "/f"]
    )
    rf2 = exec_fn(
        ["reg", "add", _FIREFOX_DOH_REG_KEY, "/v", "Locked", "/t", "REG_DWORD", "/d", "1", "/f"]
    )
    ok_all = ok_all and rf1.returncode == 0 and rf2.returncode == 0
    if ok_all:
        LOGGER.info("[L3][agent ] Disabled browser DoH, BuiltInDnsClient & QUIC policies")
    return ok_all


def restore_browser_doh_policies(*, runner: CommandRunner | None = None) -> bool:
    """Go cac khoa Registry DoH/QUIC do OGK dat khi Agent dung sach se."""
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    for reg_key in _BROWSER_DOH_REG_KEYS:
        exec_fn(["reg", "delete", reg_key, "/v", "DnsOverHttpsMode", "/f"])
        exec_fn(["reg", "delete", reg_key, "/v", "BuiltInDnsClientEnabled", "/f"])
        exec_fn(["reg", "delete", reg_key, "/v", "QuicAllowed", "/f"])
    exec_fn(["reg", "delete", _FIREFOX_DOH_REG_KEY, "/v", "Enabled", "/f"])
    exec_fn(["reg", "delete", _FIREFOX_DOH_REG_KEY, "/v", "Locked", "/f"])
    LOGGER.info("[L3][agent ] Restored browser DoH & QUIC policies")
    return True


def apply_dns_firewall_guard(*, runner: CommandRunner | None = None) -> bool:
    """Them luat Windows Firewall chan ro ri IPv6 DNS, DoT/DoQ (853) va DoH IPs (443).

    Ly do bao mat (M3 / F-05): Tren mang Wi-Fi/Hotspot co IPv6 (vi du 2401:d800::),
    trinh duyet thuong di vong qua IPv6 DNS cua nha mang hoac DoH cong 443 toi
    1.1.1.1/8.8.8.8. Chan cac duong vong nay ma KHONG chan upstream IPv4 1.1.1.1:53
    cua OGK giup 100% truy van phai di qua OGK DNS Proxy.
    """
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    remove_dns_firewall_guard(runner=exec_fn)
    ok_all = True
    for name, extra_args in _OGK_FIREWALL_RULES:
        cmd = [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={name}",
            "dir=out",
            "action=block",
            *extra_args,
        ]
        res = exec_fn(cmd)
        if res.returncode != 0:
            ok_all = False
            LOGGER.warning(
                "[L3][agent ] Failed adding firewall rule %s: %s", name, res.stderr or res.stdout
            )
    if ok_all:
        LOGGER.info(
            "[L3][agent ] Applied %d OGK DNS Firewall Guard rules", len(_OGK_FIREWALL_RULES)
        )
    return ok_all


def _sync_temp_ip_firewall_locked(
    exec_fn: CommandRunner,
    *,
    schedule_timer: bool,
) -> bool:
    """Dong bo luat Firewall tam thoi tu tap ``_temp_blocked_domain_ips`` dang con han."""
    global _temp_ip_block_timer
    now = time.monotonic()
    expired = [k for k, (_ips, exp) in _temp_blocked_domain_ips.items() if exp <= now]
    for k in expired:
        _temp_blocked_domain_ips.pop(k, None)

    if _temp_ip_block_timer is not None:
        _temp_ip_block_timer.cancel()
        _temp_ip_block_timer = None

    exec_fn(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={_TEMP_IP_BLOCK_RULE}"])

    merged_ips: list[str] = []
    seen: set[str] = set()
    next_expiry: float | None = None
    for ip_set, exp in _temp_blocked_domain_ips.values():
        if next_expiry is None or exp < next_expiry:
            next_expiry = exp
        for ip_str in sorted(ip_set):
            if ip_str not in seen:
                seen.add(ip_str)
                merged_ips.append(ip_str)
            if len(merged_ips) >= 128:
                break
        if len(merged_ips) >= 128:
            break

    if not merged_ips:
        return True

    res = exec_fn(
        [
            "netsh",
            "advfirewall",
            "firewall",
            "add",
            "rule",
            f"name={_TEMP_IP_BLOCK_RULE}",
            "dir=out",
            "action=block",
            f"remoteip={','.join(merged_ips)}",
        ]
    )
    if res.returncode != 0:
        LOGGER.warning(
            "[L3][agent ] Failed adding temporary IP cut rule: %s", res.stderr or res.stdout
        )
        return False

    if schedule_timer and next_expiry is not None:
        delay = max(1.0, next_expiry - now)

        def _expire_tick() -> None:
            with _temp_ip_block_lock:
                _sync_temp_ip_firewall_locked(_default_command_runner, schedule_timer=True)

        timer = threading.Timer(delay, _expire_tick)
        timer.daemon = True
        timer.start()
        _temp_ip_block_timer = timer
    return True


def clear_temp_ip_block(*, runner: CommandRunner | None = None) -> bool:
    """Go toan bo luat Firewall tam thoi cat socket cua ten mien vua chan lai."""
    global _temp_ip_block_timer
    with _temp_ip_block_lock:
        _temp_blocked_domain_ips.clear()
        if _temp_ip_block_timer is not None:
            _temp_ip_block_timer.cancel()
            _temp_ip_block_timer = None
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    exec_fn(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={_TEMP_IP_BLOCK_RULE}"])
    return True


def unblock_temp_domain_ips(
    domain_keys: Sequence[str] | set[str] | frozenset[str],
    *,
    runner: CommandRunner | None = None,
) -> bool:
    """Go ngay cac IP tam chan cua rieng ten mien vua duoc mo chan (giu nguyen mien khac)."""
    norm_keys = {str(k).strip().lower().rstrip(".") for k in domain_keys if str(k).strip()}
    if not norm_keys:
        return True
    with _temp_ip_block_lock:
        changed = False
        for key in norm_keys:
            if key in _temp_blocked_domain_ips:
                _temp_blocked_domain_ips.pop(key, None)
                changed = True
        if not changed:
            return True
        if sys.platform != "win32" and runner is None:
            return True
        exec_fn = runner or _default_command_runner
        return _sync_temp_ip_firewall_locked(exec_fn, schedule_timer=(runner is None))


def block_active_ips_temporarily(
    ips: Sequence[str],
    *,
    domain_key: str = "default",
    duration_sec: float = 65.0,
    runner: CommandRunner | None = None,
) -> bool:
    """Cat socket TCP dang mo va chan tam thoi (mac dinh 65s) cac IP cong khai cua mien vua chan.

    Ly do:
    1. ``terminate_tcp_connections_to_ips`` gui TCP RST ngat ngay ket noi HTTP/2 dang ESTABLISHED
       (vi Windows Firewall stateful khong tu ngat ket noi da thiet lap truoc do).
    2. Cong don IP theo tung ``domain_key`` (khong ghi de khi phu huynh chan lien tiep TikTok
       roi YouTube) va giu 65s (> cache HostResolver 60s cua Chrome) roi tu dong go.
    """
    valid_ips: set[str] = set()
    for raw in ips:
        try:
            addr = ipaddress.ip_address(str(raw).strip())
        except ValueError:
            continue
        if not addr.is_global:
            continue
        valid_ips.add(str(addr))
        if len(valid_ips) >= 64:
            break
    if not valid_ips:
        return False

    if runner is None:
        terminate_tcp_connections_to_ips(sorted(valid_ips))

    key = str(domain_key or "default").strip().lower().rstrip(".") or "default"
    expiry = time.monotonic() + max(1.0, float(duration_sec))
    with _temp_ip_block_lock:
        existing_ips, _ = _temp_blocked_domain_ips.get(key, (set(), 0.0))
        _temp_blocked_domain_ips[key] = (existing_ips | valid_ips, expiry)
        if sys.platform != "win32" and runner is None:
            return True
        exec_fn = runner or _default_command_runner
        ok = _sync_temp_ip_firewall_locked(
            exec_fn, schedule_timer=(duration_sec > 0 and runner is None)
        )
    if ok:
        LOGGER.info(
            "[L3][agent ] Cutting active sockets for %s (%d IP(s), %.0fs)",
            key,
            len(valid_ips),
            duration_sec,
        )
    return ok


def remove_dns_firewall_guard(*, runner: CommandRunner | None = None) -> bool:
    """Xoa sach cac luat Windows Firewall ``OGK-DNS-Guard-*`` khi Agent dung."""
    if sys.platform != "win32" and runner is None:
        return True
    exec_fn = runner or _default_command_runner
    clear_temp_ip_block(runner=exec_fn)
    for name, _ in _OGK_FIREWALL_RULES:
        exec_fn(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])
    return True


def _default_windows_hosts_path() -> Path:
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    return Path(sys_root) / "System32" / "drivers" / "etc" / "hosts"


def _strip_ogk_hosts_block(content: str) -> str:
    lines = content.splitlines()
    kept: list[str] = []
    inside = False
    for line in lines:
        stripped = line.strip()
        if stripped == _HOSTS_BEGIN:
            inside = True
            continue
        if stripped == _HOSTS_END:
            inside = False
            continue
        if not inside:
            kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    return ("\n".join(kept) + "\n") if kept else ""


def sync_hosts_doh_block(
    doh_domains: Sequence[str],
    *,
    hosts_path: Path | None = None,
) -> bool:
    """Ghi khoi chan ten mien DoH trong tep hosts (khong cham dong cua nguoi dung).

    Chi chan cac ten mien DoH (vd dns.google, cloudflare-dns.com) de ep trinh duyet
    quay ve hoi OGK DNS Proxy 127.0.0.1:53 (giu nguyen luong log va popup chan web).
    """
    if sys.platform != "win32" and hosts_path is None:
        return True
    target = hosts_path or _default_windows_hosts_path()
    try:
        existing = target.read_text(encoding="utf-8", errors="ignore") if target.exists() else ""
        cleaned = _strip_ogk_hosts_block(existing)
        safe_domains = sorted(
            {
                d.strip().lower().rstrip(".")
                for d in doh_domains
                if isinstance(d, str)
                and d.strip()
                and all(ch in "abcdefghijklmnopqrstuvwxyz0123456789.-" for ch in d.strip().lower())
            }
        )
        block_lines = [_HOSTS_BEGIN]
        for dom in safe_domains:
            block_lines.append(f"0.0.0.0 {dom}")
            block_lines.append(f":: {dom}")
        block_lines.append(_HOSTS_END)
        new_text = (
            cleaned
            + ("\n" if cleaned and not cleaned.endswith("\n") else "")
            + "\n".join(block_lines)
            + "\n"
        )
        target.write_text(new_text, encoding="utf-8")
        LOGGER.info("[L3][agent ] Synced %d DoH block entries to hosts file", len(safe_domains))
        return True
    except OSError as exc:
        LOGGER.warning("[L3][agent ] Could not update hosts file %s: %s", target, exc)
        return False


def clear_hosts_managed_block(*, hosts_path: Path | None = None) -> bool:
    """Xoa khoi ``# BEGIN OGK MANAGED BLOCK`` khoi tep hosts khi Agent dung."""
    if sys.platform != "win32" and hosts_path is None:
        return True
    target = hosts_path or _default_windows_hosts_path()
    try:
        if not target.exists():
            return True
        existing = target.read_text(encoding="utf-8", errors="ignore")
        if _HOSTS_BEGIN not in existing:
            return True
        target.write_text(_strip_ogk_hosts_block(existing), encoding="utf-8")
        LOGGER.info("[L3][agent ] Removed OGK managed block from hosts file")
        return True
    except OSError as exc:
        LOGGER.warning("[L3][agent ] Could not clean hosts file %s: %s", target, exc)
        return False


def launch_tray_in_active_session(
    *,
    local_token: str | None = None,
    python_exe: str | None = None,
) -> bool:
    """Khoi chay lai Tray UI vao phien nguoi dung tuong tac tu Windows Service (Session 0).

    Ly do bao mat (NT1): Khi tre dong tien trinh Tray UI o phien Standard User, Service
    (chay quyen SYSTEM) chu dong mo lai Tray UI bang ``WTSQueryUserToken`` +
    ``CreateProcessAsUser`` thay vi tu tat Service. Chi dung Agent khi khong the khoi
    tao UI o muc he thong.
    """
    if sys.platform != "win32":
        return False
    session_id = get_active_console_session_id()
    if session_id is None:
        return False
    try:
        import win32process  # type: ignore[import-untyped]
        import win32profile  # type: ignore[import-untyped]
        import win32security  # type: ignore[import-untyped]
        import win32ts  # type: ignore[import-untyped]

        user_token = win32ts.WTSQueryUserToken(session_id)
        dup_token = win32security.DuplicateTokenEx(
            user_token,
            win32security.SecurityIdentification,
            win32security.TOKEN_ALL_ACCESS,
            win32security.TokenPrimary,
        )
        env = win32profile.CreateEnvironmentBlock(dup_token, False)
        if local_token:
            env[LOCAL_TOKEN_ENV_VAR] = local_token
        exe = python_exe or sys.executable
        cmd_line = f'"{exe}" -m agent.tray'
        startup = win32process.STARTUPINFO()
        startup.lpDesktop = "winsta0\\default"
        win32process.CreateProcessAsUser(
            dup_token,
            None,
            cmd_line,
            None,
            None,
            False,
            win32process.CREATE_UNICODE_ENVIRONMENT | win32process.CREATE_NO_WINDOW,
            env,
            str(Path(__file__).resolve().parents[1]),
            startup,
        )
        LOGGER.info("[L3][agent ] Relaunched Tray UI in active session %d", session_id)
        return True
    except Exception as exc:  # noqa: BLE001
        LOGGER.warning("[L3][agent ] Unable to relaunch Tray UI in session %d: %s", session_id, exc)
        return False


def is_tray_process_running(
    process_iter_fn: Callable[[Sequence[str]], Any] = psutil.process_iter,
) -> bool:
    """Kiem tra tien trinh Tray UI that cua OGK co dang chay trong he thong khong (NT1).

    Ly do bao mat: Chong gia mao tien trinh an chua chuoi ``agent.tray`` trong tham so
    (vi du ``cmd.exe /c echo agent.tray``) bang cach yeu cau dung nhom tham so lien ke
    ``-m agent.tray`` tren ``python.exe``/``pythonw.exe`` hoac dung duong dan cai dat
    ``Program Files\\OGK\\ogk-tray.exe``.
    """
    prog_ogk = os.path.normcase(
        os.path.normpath(os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "OGK"))
    )
    try:
        for proc in process_iter_fn(["name", "exe", "cmdline"]):
            info = proc.info if hasattr(proc, "info") else proc
            name = str(info.get("name") or "").strip().lower()
            exe_raw = info.get("exe")
            if name in ("ogk-tray.exe", "ogk_tray.exe"):
                if not exe_raw:
                    continue
                parent = os.path.dirname(
                    os.path.normcase(
                        os.path.normpath(str(Path(str(exe_raw)).resolve(strict=False)))
                    )
                )
                if parent == prog_ogk or parent.startswith(prog_ogk + os.sep):
                    return True
            if name in ("python.exe", "pythonw.exe", "python", "python3", "py.exe") or (
                name.startswith(("python3", "pythonw3")) and name.endswith(".exe")
            ):
                cmdline = info.get("cmdline") or []
                if isinstance(cmdline, (list, tuple)):
                    tokens = [str(part).strip().lower() for part in cmdline]
                    for idx in range(len(tokens) - 1):
                        if tokens[idx] == "-m" and tokens[idx + 1] == "agent.tray":
                            return True
    except (psutil.Error, OSError):
        return False
    return False

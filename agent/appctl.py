"""Bo kiem soat ung dung (App Controller) cho OGK-Agent tren Windows.

Module nay thuoc phan viec cua Duong (Khoi A - Luong L2, L3, L4).
Nhiem vu chinh:
1. Quet tien trinh dinh ky bang ``psutil`` va doi chieu ca ten tien trinh lan
   ma bam SHA-256 cua tep ``.exe`` (co bo dem cache theo duong dan + mtime + size).
2. Nho doi chieu SHA-256, viec doi ten tep (vi du ``notepad.exe`` -> ``game.exe``
   hoac ``game.exe`` -> ``word.exe``) van bi nhan dien dung.
3. Ho tro hai che do ``blocklist`` va ``allowlist`` theo ``docs/CONTRACT.md``.
4. Bao ve tuyet doi cac tien trinh he thong Windows va tien trinh tro nang / OGK
   de khong bao gio lam treo may hoac chan chuc nang khan cap (NT6).
5. Phat sinh su kien chuan 7 truong (``app_start``, ``app_stop``, ``blocked_app``)
   va thong tin giai thich ly do chan + nguoi dat luat cho Tray UI (NT4).
"""

from __future__ import annotations

import hashlib
import logging
import os
import struct
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import psutil

from agent.timekeeper import VALID_EVENT_TYPES

LOGGER = logging.getLogger(__name__)

AppMode = Literal["blocklist", "allowlist"]

# Tien trinh nhan/gia lap cua Windows khong co duong dan .exe thong thuong.
KERNEL_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "memory compression",
        "secure system",
    }
)

# Tien trinh OGK chi duoc bao ve khi chay tu thu muc cai dat tin cay hoac dung PID.
OGK_PROCESS_NAMES: frozenset[str] = frozenset({"ogk-agent.exe", "ogk-tray.exe"})

# Danh sach tien trinh he thong Windows, bao mat, tro nang (NT6) va OGK.
# Ly do bao mat: Chi bao ve cac tien trinh nay khi chung that su nam trong thu muc
# he thong Windows chi Admin/SYSTEM moi ghi duoc (chong gia mao doi ten game.exe
# thanh explorer.exe / svchost.exe trong thu muc nguoi dung).
PROTECTED_PROCESS_NAMES: frozenset[str] = (
    KERNEL_PROCESS_NAMES
    | OGK_PROCESS_NAMES
    | frozenset(
        {
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "services.exe",
            "lsass.exe",
            "lsaiso.exe",
            "svchost.exe",
            "winlogon.exe",
            "logonui.exe",
            "dwm.exe",
            "explorer.exe",
            "fontdrvhost.exe",
            "sihost.exe",
            "taskhostw.exe",
            "runtimebroker.exe",
            "ctfmon.exe",
            "conhost.exe",
            "spoolsv.exe",
            "searchindexer.exe",
            "audiodg.exe",
            "wudfhost.exe",
            "msmpeng.exe",
            "nissrv.exe",
            "securityhealthservice.exe",
            "securityhealthsystray.exe",
            "narrator.exe",
            "osk.exe",
            "magnify.exe",
            "utilman.exe",
        }
    )
)

# Cac tien trinh nen he dieu hanh Windows (khong phai ung dung nguoi dung chu dong mo).
# Van di qua evaluate_process() de chan neu bi gia mao/them vao blocklist, nhung khong
# ghi app_start/app_stop de tranh lam nhieu Top 10 ung dung tren Dashboard cua phu huynh.
BACKGROUND_TELEMETRY_IGNORE_NAMES: frozenset[str] = frozenset(
    {
        "aggregatorhost.exe",
        "applicationframehost.exe",
        "backgroundtaskhost.exe",
        "compkgsrv.exe",
        "crashpad_handler.exe",
        "crossdeviceresume.exe",
        "crossdeviceservice.exe",
        "dashost.exe",
        "dllhost.exe",
        "elevation_service.exe",
        "filecoauth.exe",
        "gamebarpresencewriter.exe",
        "googlecrashhandler.exe",
        "googlecrashhandler64.exe",
        "googleupdate.exe",
        "lockapp.exe",
        "microsoftedgeupdate.exe",
        "mousocoreworker.exe",
        "msedgewebview2.exe",
        "onedrive.exe",
        "phoneexperiencehost.exe",
        "searchapp.exe",
        "searchfilterhost.exe",
        "searchhost.exe",
        "searchprotocolhost.exe",
        "shellexperiencehost.exe",
        "smartscreen.exe",
        "sppsvc.exe",
        "startmenuexperiencehost.exe",
        "systemsettingsbroker.exe",
        "textinputhost.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "useroobebroker.exe",
        "webviewhost.exe",
        "widgets.exe",
        "widgetservice.exe",
        "wmiprvse.exe",
    }
)


def _build_trusted_system_dirs() -> tuple[str, ...]:
    """Cac thu muc he thong Windows chi SYSTEM/Administrators moi co quyen ghi."""
    win_root = os.environ.get("SystemRoot", r"C:\Windows")
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    prog_data = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    raw_dirs = (
        win_root,
        os.path.join(win_root, "System32"),
        os.path.join(win_root, "SysWOW64"),
        os.path.join(win_root, "WinSxS"),
        os.path.join(win_root, "SystemApps"),
        os.path.join(prog_files, "Windows Defender"),
        os.path.join(prog_data, "Microsoft", "Windows Defender"),
    )
    return tuple(os.path.normcase(os.path.normpath(d)) for d in raw_dirs)


def _is_in_trusted_system_location(app_name: str, exe_path: str | Path) -> bool:
    """Kiem tra duong dan .exe (da giai ma symlink va '..') co thuoc Windows he thong khong."""
    try:
        resolved = str(Path(exe_path).resolve(strict=False))
    except OSError:
        resolved = str(exe_path)
    norm_exe = os.path.normcase(os.path.normpath(resolved))
    parent_dir = os.path.dirname(norm_exe)
    win_root = os.path.normcase(os.path.normpath(os.environ.get("SystemRoot", r"C:\Windows")))
    if app_name == "explorer.exe" and parent_dir == win_root:
        return True
    trusted_subtrees = _build_trusted_system_dirs()[1:]  # System32, SysWOW64, WinSxS, Defender...
    for prefix in trusted_subtrees:
        if parent_dir == prefix or parent_dir.startswith(prefix + os.sep):
            return True
    return False


_FORBIDDEN_SUBJECT_TOKENS = ("http://", "https://", "/", "\\", "?", "&")


def _format_utc_iso(dt_utc: datetime) -> str:
    """Chuan hoa thoi gian ve chuoi UTC ISO-8601."""
    return dt_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Anh xa biet danh ung dung pho bien tren Windows de khi phu huynh nhap "word.exe"
# hay "discord.exe" / "roblox.exe", Agent tu dong khop dung cac tien trinh thuc te.
APP_COMPANION_ALIASES: dict[str, tuple[str, ...]] = {
    "word.exe": ("winword.exe",),
    "winword.exe": ("winword.exe",),
    "excel.exe": ("excel.exe",),
    "powerpoint.exe": ("powerpnt.exe",),
    "powerpnt.exe": ("powerpnt.exe",),
    "discord.exe": ("discord.exe", "discordptb.exe", "discordcanary.exe"),
    "roblox.exe": (
        "roblox.exe",
        "robloxplayerbeta.exe",
        "robloxplayerlauncher.exe",
        "robloxstudiobeta.exe",
    ),
    "robloxplayerbeta.exe": (
        "robloxplayerbeta.exe",
        "robloxplayerlauncher.exe",
        "robloxstudiobeta.exe",
    ),
    "edge.exe": ("msedge.exe",),
    "vscode.exe": ("code.exe",),
    "paint.exe": ("mspaint.exe",),
    "calc.exe": ("calc.exe", "calculatorapp.exe"),
    "calculator.exe": ("calc.exe", "calculatorapp.exe"),
    "calculatorapp.exe": ("calculatorapp.exe", "calc.exe"),
    "minecraft.exe": ("minecraft.exe", "minecraftlauncher.exe", "minecraft.windows.exe"),
    "teams.exe": ("teams.exe", "ms-teams.exe"),
    "valorant.exe": ("valorant.exe", "valorant-win64-shipping.exe"),
}


def expand_app_rule_names(name: str) -> frozenset[str]:
    """Mo rong ten quy tac ung dung sang cac tien trinh dong hanh tren Windows."""
    norm = sanitize_app_name(name)
    if not norm:
        return frozenset()
    aliases = APP_COMPANION_ALIASES.get(norm, ())
    return frozenset({norm, *aliases})


def sanitize_app_name(raw_name: str) -> str:
    """Chuan hoa ten ung dung ve dung ten tep thuc thi (NT2 - toi thieu du lieu).

    Chi giu lai ten tep (vi du ``chrome.exe``), bo dau cham/khoang trang cuoi (Windows
    tu bo dau cham cuoi ten tep) va loai bo duong dan/ky tu URL de chong ne ten va ro du lieu.
    """
    cleaned = raw_name.strip().replace("\\", "/")
    basename = cleaned.rsplit("/", maxsplit=1)[-1].strip().rstrip(".").lower()
    if not basename or any(tok in basename for tok in _FORBIDDEN_SUBJECT_TOKENS):
        return ""
    return basename[:128]


def _normalize_sha256(value: str) -> str:
    """Chuan hoa chuoi SHA-256 hex (hoac rong neu luat chi chan theo ten)."""
    cleaned = value.strip().lower()
    if not cleaned:
        return ""
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError(f"Ma bam SHA-256 khong hop le: {value!r}")
    return cleaned


def _pe_declared_image_end(path: Path) -> int | None:
    """Doc bang section cua tep PE (.exe) de tinh kich thuoc thuc khong bao gom PE overlay.

    Ly do bao mat: Ke tan cong co the sao chep ``game.exe`` -> ``hocbai.exe`` va noi them
    1 byte (hoac 300 MiB rac) vao cuoi tep (PE Overlay) de lam doi SHA-256 toan tep ma
    Windows PE loader van chay binh thuong. Tinh ``max(PointerToRawData + SizeOfRawData)``
    cho phep bam rieng phan ma thuc thi goc va bo qua overlay.
    """
    try:
        with path.open("rb") as handle:
            dos = handle.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return None
            e_lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
            if e_lfanew < 64 or e_lfanew > 16 * 1024 * 1024:
                return None
            handle.seek(e_lfanew)
            pe_hdr = handle.read(24)
            if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
                return None
            num_sections = struct.unpack_from("<H", pe_hdr, 6)[0]
            size_opt = struct.unpack_from("<H", pe_hdr, 20)[0]
            if num_sections == 0 or num_sections > 96 or size_opt > 65536:
                return None
            sec_table_offset = e_lfanew + 24 + size_opt
            handle.seek(sec_table_offset)
            sec_data = handle.read(num_sections * 40)
            if len(sec_data) < num_sections * 40:
                return None
            pe_end = sec_table_offset + num_sections * 40
            for idx in range(num_sections):
                raw_size, raw_ptr = struct.unpack_from("<II", sec_data, idx * 40 + 16)
                if raw_size > 0 and raw_ptr > 0:
                    pe_end = max(pe_end, raw_ptr + raw_size)
            return pe_end
    except OSError:
        return None


def get_pe_original_filename(exe_path: str | Path | None) -> str:
    """Doc truong ``OriginalFilename`` trong PE VersionInfo tren Windows (chong doi ten + overlay)."""
    if not exe_path or sys.platform != "win32":
        return ""
    try:
        import win32api  # type: ignore[import-untyped]

        translations = win32api.GetFileVersionInfo(str(exe_path), r"\VarFileInfo\Translation")
        if not translations:
            return ""
        lang, codepage = translations[0]
        key = rf"\StringFileInfo\{lang:04X}{codepage:04X}\OriginalFilename"
        orig = win32api.GetFileVersionInfo(str(exe_path), key)
        return sanitize_app_name(str(orig or ""))
    except Exception:  # noqa: BLE001 - khong phai moi .exe deu co VersionInfo
        return ""


class FileHashCache:
    """Bo dem ma bam SHA-256 (toan tep + PE khong overlay) gioi han LRU.

    Ly do bao mat & chong DoS:
    - Bam SHA-256 tep ``.exe`` va phan PE khong overlay giup nhan dien ung dung du tre
      doi ten tep VA noi them 1 byte (hoac don 300 MiB rac) vao cuoi tep.
    - Gioi han ``max_entries`` (LRU) tranh tran RAM khi sinh hang nghin tep tam (CWE-770).
    - Gioi han ``max_file_bytes`` (mac dinh 256 MiB) tranh treo vong quet voi tep khong lo.
    """

    def __init__(
        self,
        chunk_size: int = 65536,
        *,
        max_entries: int = 2048,
        max_file_bytes: int = 256 * 1024 * 1024,
    ) -> None:
        self._chunk_size = chunk_size
        self._max_entries = max(16, max_entries)
        self._max_file_bytes = max(1024, max_file_bytes)
        self._lock = threading.Lock()
        self._cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self._pe_cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self._orig_name_cache: OrderedDict[tuple[str, int, int], str] = OrderedDict()
        self.hits: int = 0
        self.misses: int = 0

    def _put_lru(
        self, store: OrderedDict[tuple[str, int, int], str], key: tuple[str, int, int], val: str
    ) -> None:
        store[key] = val
        store.move_to_end(key)
        while len(store) > self._max_entries:
            store.popitem(last=False)

    def get_sha256(self, exe_path: str | Path | None) -> str | None:
        """Tra ve SHA-256 lowercase 64 ky tu cua tep thuc thi, hoac None neu khong doc duoc."""
        if not exe_path:
            return None
        path = Path(exe_path)
        try:
            st = path.stat()
        except OSError:
            return None
        if st.st_size > self._max_file_bytes:
            LOGGER.warning(
                "[L3][agent ] Skipping full-file SHA-256 for oversized binary (%d bytes): %s",
                st.st_size,
                path.name,
            )
            return None

        key = (os.path.normcase(str(path)), st.st_mtime_ns, st.st_size)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                self.hits += 1
                return cached

        digest = hashlib.sha256()
        try:
            with path.open("rb") as handle:
                while chunk := handle.read(self._chunk_size):
                    digest.update(chunk)
        except OSError:
            return None

        result = digest.hexdigest().lower()
        with self._lock:
            self._put_lru(self._cache, key, result)
            self.misses += 1
        return result

    def get_pe_image_sha256(self, exe_path: str | Path | None) -> str | None:
        """Tra ve SHA-256 cua phan PE khong bao gom PE overlay (chong noi 1 byte / don rac)."""
        if not exe_path:
            return None
        path = Path(exe_path)
        try:
            st = path.stat()
        except OSError:
            return None

        key = (os.path.normcase(str(path)), st.st_mtime_ns, st.st_size)
        with self._lock:
            cached = self._pe_cache.get(key)
            if cached is not None:
                self._pe_cache.move_to_end(key)
                return cached or None

        pe_end = _pe_declared_image_end(path)
        if pe_end is None or pe_end > st.st_size or pe_end > self._max_file_bytes:
            with self._lock:
                self._put_lru(self._pe_cache, key, "")
            return None

        digest = hashlib.sha256()
        remaining = pe_end
        try:
            with path.open("rb") as handle:
                while remaining > 0:
                    chunk = handle.read(min(self._chunk_size, remaining))
                    if not chunk:
                        break
                    digest.update(chunk)
                    remaining -= len(chunk)
        except OSError:
            return None

        result = digest.hexdigest().lower()
        with self._lock:
            self._put_lru(self._pe_cache, key, result)
        return result

    def get_original_filename(self, exe_path: str | Path | None) -> str:
        """Doc va cache ``OriginalFilename`` trong PE VersionInfo."""
        if not exe_path:
            return ""
        path = Path(exe_path)
        try:
            st = path.stat()
        except OSError:
            return ""
        key = (os.path.normcase(str(path)), st.st_mtime_ns, st.st_size)
        with self._lock:
            cached = self._orig_name_cache.get(key)
            if cached is not None:
                self._orig_name_cache.move_to_end(key)
                return cached
        orig = get_pe_original_filename(path)
        with self._lock:
            self._put_lru(self._orig_name_cache, key, orig)
        return orig

    def clear(self) -> None:
        """Xoa toan bo bo dem hash."""
        with self._lock:
            self._cache.clear()
            self._pe_cache.clear()
            self._orig_name_cache.clear()


@dataclass(frozen=True)
class AppRule:
    """Mot muc quy tac kiem soat ung dung trong Policy JSON."""

    name: str
    sha256: str = ""
    reason: str = "Ứng dụng nằm trong danh sách bị chặn"


@dataclass(frozen=True)
class AppPolicy:
    """Phan quy tac ung dung trich tu Policy JSON (docs/CONTRACT.md)."""

    policy_id: str = "pol_default"
    policy_version: int = 0
    child_id: str = "ch_unknown"
    set_by: str = "Phụ huynh"
    mode: AppMode = "blocklist"
    items: tuple[AppRule, ...] = ()

    @classmethod
    def from_policy_dict(cls, raw: dict[str, Any]) -> AppPolicy:
        """Doc va xac thuc truong ``app_rules`` tu Policy JSON."""
        app_rules = raw.get("app_rules") or {}
        mode_raw = str(app_rules.get("mode", "blocklist")).strip().lower()
        if mode_raw not in ("blocklist", "allowlist"):
            raise ValueError(f"app_rules.mode khong hop le: {mode_raw!r}")

        parsed_items: list[AppRule] = []
        for entry in app_rules.get("items") or []:
            if not isinstance(entry, dict):
                continue
            name = sanitize_app_name(str(entry.get("name", "")))
            sha256 = _normalize_sha256(str(entry.get("sha256", "")))
            if not name and not sha256:
                continue
            reason = str(entry.get("reason") or "Ứng dụng nằm trong danh sách bị chặn").strip()
            if not reason:
                reason = "Ứng dụng nằm trong danh sách bị chặn"
            parsed_items.append(AppRule(name=name, sha256=sha256, reason=reason))

        set_by = str(raw.get("set_by") or "Phụ huynh").strip() or "Phụ huynh"
        return cls(
            policy_id=str(raw.get("policy_id", "pol_default")),
            policy_version=int(raw.get("policy_version", 0)),
            child_id=str(raw.get("child_id", "ch_unknown")),
            set_by=set_by,
            mode=mode_raw,  # type: ignore[arg-type]
            items=tuple(parsed_items),
        )


@dataclass(frozen=True)
class AppScanResult:
    """Ket qua mot luot quet tien trinh cua ``AppController``."""

    blocked: list[dict[str, str]]
    events: list[dict[str, Any]]
    last_block: dict[str, str] | None


class AppController:
    """Quet tien trinh, chan ung dung cam theo ten + SHA-256 va ghi su kien toi thieu."""

    def __init__(
        self,
        device_id: str,
        policy: AppPolicy | dict[str, Any] | None = None,
        *,
        hash_cache: FileHashCache | None = None,
        process_iter_fn: Callable[[Sequence[str]], Iterable[Any]] = psutil.process_iter,
        foreground_pid_fn: Callable[[], int | None] | None = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], datetime] | None = None,
        own_pids: set[int] | None = None,
        terminate_timeout_sec: float = 1.5,
    ) -> None:
        self.device_id = device_id
        self._foreground_pid_fn = foreground_pid_fn
        self.hash_cache = hash_cache or FileHashCache()
        self._process_iter_fn = process_iter_fn
        self._monotonic_fn = monotonic_fn
        self._wall_clock_fn = (
            wall_clock_fn if wall_clock_fn is not None else lambda: datetime.now(UTC)
        )
        self._terminate_timeout_sec = max(0.1, min(terminate_timeout_sec, 0.5))
        self._own_pids: frozenset[int] = frozenset(
            own_pids if own_pids is not None else {0, 4, os.getpid(), os.getppid()}
        )
        self._lock = threading.RLock()

        if policy is None:
            self._policy = AppPolicy()
        elif isinstance(policy, AppPolicy):
            self._policy = policy
        else:
            self._policy = AppPolicy.from_policy_dict(policy)

        self._active_app_start_mono: dict[str, float] = {}
        self._last_block: dict[str, str] | None = None

    @property
    def policy(self) -> AppPolicy:
        """Chinh sach ung dung dang ap dung."""
        with self._lock:
            return self._policy

    def update_policy(self, policy: AppPolicy | dict[str, Any]) -> None:
        """Nap nong chinh sach ung dung moi khong can khoi dong lai Service (L2)."""
        new_policy = policy if isinstance(policy, AppPolicy) else AppPolicy.from_policy_dict(policy)
        with self._lock:
            old_version = self._policy.policy_version
            self._policy = new_policy
        LOGGER.info(
            "[L2][agent ] Policy v%s -> v%s applied to appctl (mode=%s, rules=%d)",
            old_version,
            new_policy.policy_version,
            new_policy.mode,
            len(new_policy.items),
        )

    def get_last_block(self) -> dict[str, str] | None:
        """Tra ve thong tin chan ung dung gan nhat ``{subject, reason, set_by}``."""
        with self._lock:
            return dict(self._last_block) if self._last_block is not None else None

    def clear_last_block(self) -> None:
        """Xoa thong bao chan ung dung gan nhat (khi purge hoac reset)."""
        with self._lock:
            self._last_block = None

    def is_protected_process(
        self,
        name: str,
        pid: int | None = None,
        exe_path: str | Path | None = None,
    ) -> bool:
        """Kiem tra tien trinh co thuoc danh sach bao ve bat kha xam pham hay khong.

        Ly do bao mat: Chong ky thuat vuot rao doi ten tep (vi du doi ``game.exe`` thanh
        ``explorer.exe``, ``svchost.exe`` hoac ``ogk-tray.exe`` trong thu muc nguoi dung).
        Neu doc duoc ``exe_path`` va tep KHONG nam trong thu muc he thong Windows/OGK tin cay
        thi KHONG duoc mien chan, de bo kiem tra SHA-256/allowlist tiep tuc xu ly.
        """
        if pid is not None and pid in self._own_pids:
            return True
        normalized = sanitize_app_name(name)
        if not normalized:
            return True
        if normalized in KERNEL_PROCESS_NAMES:
            return True
        if normalized not in PROTECTED_PROCESS_NAMES:
            return False
        # Neu khong doc duoc exe_path (AccessDenied voi tien trinh SYSTEM/PPL that), bao ve an toan.
        if not exe_path:
            return True
        if normalized in OGK_PROCESS_NAMES:
            # Chi tin cay thu muc cai dat chi Admin/SYSTEM ghi duoc (%ProgramFiles%\OGK).
            prog_ogk = os.path.normcase(
                os.path.normpath(
                    os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "OGK")
                )
            )
            try:
                resolved = str(Path(exe_path).resolve(strict=False))
            except OSError:
                resolved = str(exe_path)
            parent_dir = os.path.dirname(os.path.normcase(os.path.normpath(resolved)))
            return parent_dir == prog_ogk or parent_dir.startswith(prog_ogk + os.sep)
        return _is_in_trusted_system_location(normalized, exe_path)

    def _make_event(
        self,
        event_type: str,
        subject: str,
        duration_sec: int,
        policy: AppPolicy,
    ) -> dict[str, Any]:
        """Tao su kien dung 7 truong theo AGENTS.md va CONTRACT.md."""
        if event_type not in VALID_EVENT_TYPES:
            raise ValueError(f"Loai su kien khong hop le: {event_type}")
        return {
            "ts": _format_utc_iso(self._wall_clock_fn()),
            "device_id": self.device_id,
            "child_id": policy.child_id,
            "type": event_type,
            "subject": subject,
            "duration_sec": max(0, int(duration_sec)),
            "policy_id": policy.policy_id,
        }

    def evaluate_process(
        self,
        name: str,
        exe_path: str | Path | None = None,
        *,
        pid: int | None = None,
        sha256_override: str | None = None,
    ) -> tuple[bool, str, str]:
        """Danh gia mot tien trinh theo chinh sach hien tai.

        Tra ve ``(is_blocked, reason, matched_by)`` voi ``matched_by`` thuoc
        ``"" | "name" | "sha256" | "allowlist"``.
        """
        app_name = sanitize_app_name(name)
        if self.is_protected_process(app_name, pid=pid, exe_path=exe_path):
            return False, "", ""

        with self._lock:
            policy = self._policy

        if policy.mode == "blocklist":
            if not policy.items:
                return False, "", ""

            # 1. Kiem tra theo ma bam SHA-256 (toan tep + PE khong overlay de chong noi 1 byte).
            hash_rules = [rule for rule in policy.items if rule.sha256]
            if hash_rules:
                proc_hash = (
                    sha256_override.strip().lower()
                    if sha256_override
                    else self.hash_cache.get_sha256(exe_path)
                )
                pe_hash = None if sha256_override else self.hash_cache.get_pe_image_sha256(exe_path)
                for rule in hash_rules:
                    if proc_hash and proc_hash == rule.sha256:
                        return True, rule.reason, "sha256"
                    if pe_hash and pe_hash == rule.sha256:
                        return True, rule.reason, "pe_sha256"

            # 2. Kiem tra theo ten tien trinh chuan hoa (gom biet danh app Windows) va PE OriginalFilename.
            for rule in policy.items:
                if rule.name and app_name in expand_app_rule_names(rule.name):
                    return True, rule.reason, "name"

            if exe_path and any(rule.name for rule in policy.items):
                orig_name = self.hash_cache.get_original_filename(exe_path)
                if orig_name:
                    for rule in policy.items:
                        if rule.name and orig_name in expand_app_rule_names(rule.name):
                            return True, rule.reason, "pe_metadata"

            return False, "", ""

        # Che do allowlist: chi cho phep tien trinh khop luat (neu luat ghim SHA-256
        # thi bat buoc dung SHA-256 de tranh doi ten game.exe thanh ten app duoc phep).
        has_hash_rules = any(rule.sha256 for rule in policy.items)
        proc_hash: str | None = None
        if has_hash_rules:
            proc_hash = (
                sha256_override.strip().lower()
                if sha256_override
                else self.hash_cache.get_sha256(exe_path)
            )

        for rule in policy.items:
            if rule.sha256:
                if proc_hash and proc_hash == rule.sha256:
                    return False, "", ""
            elif rule.name and app_name == rule.name:
                return False, "", ""

        return True, "Ứng dụng không nằm trong danh sách được phép", "allowlist"

    def _terminate_process(self, proc: Any, app_name: str, pid: int) -> bool:
        """Ket thuc tien trinh bi chan mot cach sach se (terminate -> wait -> kill)."""
        try:
            proc.terminate()
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return True
        except (psutil.AccessDenied, OSError) as exc:
            LOGGER.warning(
                "[L3][agent ] Cannot terminate blocked app %s (pid=%d): %s",
                app_name,
                pid,
                exc,
            )
            return False

        try:
            proc.wait(timeout=self._terminate_timeout_sec)
            return True
        except psutil.TimeoutExpired:
            try:
                proc.kill()
                return True
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                return True
            except (psutil.AccessDenied, OSError) as exc:
                LOGGER.warning(
                    "[L3][agent ] Cannot force-kill blocked app %s (pid=%d): %s",
                    app_name,
                    pid,
                    exc,
                )
                return False
        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            return True

    def scan_once(self, *, track_usage: bool = True) -> AppScanResult:
        """Quet danh sach tien trinh hien tai, chan app vi pham va ghi app_start/app_stop.

        - Chan ung dung (``evaluate_process``) LUON quet toan bo tien trinh dang chay
          de tre khong the an app cam xuong nen.
        - Ghi nhan thoi luong (``app_start``/``app_stop``): neu co ``foreground_pid_fn``
          (tren Windows), CHI tinh dung 1 ung dung dang hien tren man hinh chinh, khong
          tinh tien trinh chay ngam de tranh cong oan thoi gian cho tre.
        """
        now_mono = self._monotonic_fn()
        with self._lock:
            policy = self._policy

        fg_pid: int | None = None
        use_foreground_only = self._foreground_pid_fn is not None
        if track_usage and use_foreground_only and self._foreground_pid_fn is not None:
            try:
                fg_pid = self._foreground_pid_fn()
            except OSError:
                fg_pid = None

        events: list[dict[str, Any]] = []
        blocked_records: list[dict[str, str]] = []
        running_allowed_apps: set[str] = set()
        blocked_this_scan: set[str] = set()
        latest_block: dict[str, str] | None = None

        for proc in self._process_iter_fn(["pid", "name", "exe"]):
            try:
                info = proc.info if hasattr(proc, "info") else {}
                pid = int(info.get("pid", -1))
                raw_name = str(info.get("name") or "")
                exe_path = info.get("exe")
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue

            app_name = sanitize_app_name(raw_name)
            if self.is_protected_process(app_name, pid=pid, exe_path=exe_path):
                continue

            is_blocked, reason, matched_by = self.evaluate_process(app_name, exe_path, pid=pid)
            if is_blocked:
                self._terminate_process(proc, app_name, pid)
                block_info = {
                    "subject": app_name,
                    "reason": reason,
                    "set_by": policy.set_by,
                }
                latest_block = block_info
                blocked_records.append({**block_info, "matched_by": matched_by})
                if app_name not in blocked_this_scan:
                    blocked_this_scan.add(app_name)
                    events.append(self._make_event("blocked_app", app_name, 0, policy))
                    LOGGER.info(
                        "[L3][agent ] Blocked app %s (matched_by=%s, set_by=%s): %s",
                        app_name,
                        matched_by,
                        policy.set_by,
                        reason,
                    )
            elif (
                track_usage
                and app_name
                and app_name not in BACKGROUND_TELEMETRY_IGNORE_NAMES
                and (not use_foreground_only or (fg_pid is not None and pid == fg_pid))
            ):
                running_allowed_apps.add(app_name)

        with self._lock:
            if latest_block is not None:
                self._last_block = latest_block

            # Ghi su kien app_start cho cac ung dung moi mo.
            for app_name in sorted(running_allowed_apps):
                if app_name not in self._active_app_start_mono:
                    self._active_app_start_mono[app_name] = now_mono
                    events.append(self._make_event("app_start", app_name, 0, policy))

            # Ghi su kien app_stop (kem thoi luong monotonic) cho ung dung da dong.
            stopped_apps = sorted(
                app for app in self._active_app_start_mono if app not in running_allowed_apps
            )
            for app_name in stopped_apps:
                start_mono = self._active_app_start_mono.pop(app_name)
                duration_sec = max(0, round(now_mono - start_mono))
                events.append(self._make_event("app_stop", app_name, duration_sec, policy))

        return AppScanResult(
            blocked=blocked_records,
            events=events,
            last_block=latest_block,
        )

    def flush_active_durations(self, *, clear_active: bool = False) -> list[dict[str, Any]]:
        """Chot thoi luong ``app_stop`` cho cac ung dung dang mo (chong mat so lieu khi tat nong).

        Neu ``clear_active=False`` (checkpoint dinh ky), dat lai moc bat dau ve ``now_mono``
        de khong bi dem trung o lan chot ke tiep.
        """
        now_mono = self._monotonic_fn()
        events: list[dict[str, Any]] = []
        with self._lock:
            policy = self._policy
            for app_name in sorted(self._active_app_start_mono):
                start_mono = self._active_app_start_mono[app_name]
                duration_sec = max(0, round(now_mono - start_mono))
                if duration_sec > 0:
                    events.append(self._make_event("app_stop", app_name, duration_sec, policy))
                if not clear_active:
                    self._active_app_start_mono[app_name] = now_mono
            if clear_active:
                self._active_app_start_mono.clear()
        return events

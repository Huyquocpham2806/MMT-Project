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
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import psutil

from agent.timekeeper import VALID_EVENT_TYPES

LOGGER = logging.getLogger(__name__)

AppMode = Literal["blocklist", "allowlist"]

# Danh sach tien trinh he thong Windows, bao mat, tro nang (NT6) va OGK.
# Tuyet doi KHONG duoc ket thuc de tranh treo OS hoac vo hieu hoa truy cap khan cap.
PROTECTED_PROCESS_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "system idle process",
        "registry",
        "memory compression",
        "secure system",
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
        "ogk-agent.exe",
        "ogk-tray.exe",
    }
)

_FORBIDDEN_SUBJECT_TOKENS = ("http://", "https://", "/", "\\", "?", "&")


def _format_utc_iso(dt_utc: datetime) -> str:
    """Chuan hoa thoi gian ve chuoi UTC ISO-8601."""
    return dt_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize_app_name(raw_name: str) -> str:
    """Chuan hoa ten ung dung ve dung ten tep thuc thi (NT2 - toi thieu du lieu).

    Chi giu lai ten tep (vi du ``chrome.exe``), loai bo duong dan va ky tu URL
    de dam bao truong ``subject`` khong bao gio lo duong dan hoac tham so dong lenh.
    """
    cleaned = raw_name.strip().replace("\\", "/")
    basename = cleaned.rsplit("/", maxsplit=1)[-1].strip().lower()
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


class FileHashCache:
    """Bo dem ma bam SHA-256 theo khoa ``(duong_dan, mtime_ns, kich_thuoc)``.

    Ly do bao mat & hieu nang:
    - Bam SHA-256 tep ``.exe`` giup nhan dien chinh xac ung dung du tre doi ten tep.
    - Cache theo ``(path, mtime_ns, size)`` tranh doc lai o dia o moi chu ky quet 2s,
      dong thoi tu dong tinh lai ngay khi tep bi chinh sua hoac ghi de.
    """

    def __init__(self, chunk_size: int = 65536) -> None:
        self._chunk_size = chunk_size
        self._lock = threading.Lock()
        self._cache: dict[tuple[str, int, int], str] = {}
        self.hits: int = 0
        self.misses: int = 0

    def get_sha256(self, exe_path: str | Path | None) -> str | None:
        """Tra ve SHA-256 lowercase 64 ky tu cua tep thuc thi, hoac None neu khong doc duoc."""
        if not exe_path:
            return None
        path = Path(exe_path)
        try:
            st = path.stat()
        except OSError:
            return None

        key = (os.path.normcase(str(path)), st.st_mtime_ns, st.st_size)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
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
            self._cache[key] = result
            self.misses += 1
        return result

    def clear(self) -> None:
        """Xoa toan bo bo dem hash."""
        with self._lock:
            self._cache.clear()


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
        monotonic_fn: Callable[[], float] = time.monotonic,
        wall_clock_fn: Callable[[], datetime] | None = None,
        own_pids: set[int] | None = None,
        terminate_timeout_sec: float = 1.5,
    ) -> None:
        self.device_id = device_id
        self.hash_cache = hash_cache or FileHashCache()
        self._process_iter_fn = process_iter_fn
        self._monotonic_fn = monotonic_fn
        self._wall_clock_fn = (
            wall_clock_fn if wall_clock_fn is not None else lambda: datetime.now(UTC)
        )
        self._terminate_timeout_sec = max(0.1, terminate_timeout_sec)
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

    def is_protected_process(self, name: str, pid: int | None = None) -> bool:
        """Kiem tra tien trinh co thuoc danh sach bao ve bat kha xam pham hay khong."""
        if pid is not None and pid in self._own_pids:
            return True
        normalized = sanitize_app_name(name)
        return not normalized or normalized in PROTECTED_PROCESS_NAMES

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
        if self.is_protected_process(app_name, pid=pid):
            return False, "", ""

        with self._lock:
            policy = self._policy

        if policy.mode == "blocklist":
            if not policy.items:
                return False, "", ""

            # 1. Kiem tra theo ma bam SHA-256 truoc (phat hien ca khi doi ten tep .exe).
            hash_rules = [rule for rule in policy.items if rule.sha256]
            if hash_rules:
                proc_hash = (
                    sha256_override.strip().lower()
                    if sha256_override
                    else self.hash_cache.get_sha256(exe_path)
                )
                if proc_hash:
                    for rule in hash_rules:
                        if proc_hash == rule.sha256:
                            return True, rule.reason, "sha256"

            # 2. Kiem tra theo ten tien trinh chuan hoa.
            for rule in policy.items:
                if rule.name and app_name == rule.name:
                    return True, rule.reason, "name"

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

    def scan_once(self) -> AppScanResult:
        """Quet danh sach tien trinh hien tai, chan app vi pham va ghi app_start/app_stop."""
        now_mono = self._monotonic_fn()
        with self._lock:
            policy = self._policy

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
            if self.is_protected_process(app_name, pid=pid):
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
            else:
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

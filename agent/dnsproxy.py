"""DNS Proxy cuc bo (`127.0.0.1:53`) loc website & ep SafeSearch cho OGK-Agent.

Module nay thuoc phan viec cua Duong (Khoi A - Luong L1, L2, L3, L4, M1-M3).
Nhiem vu chinh:
1. Lang nghe truy van DNS UDP tai ``127.0.0.1:53`` (hoac cong tuy chon nhu ``5353``).
2. Ap dung quy tac loc theo dung thu tu uu tien:
   ``Mien chan (Exempt - NT6) > Cho phep (Allowed) > Chan rieng (Blocked)
   > Chan DoH/Canary > Nhom danh muc (6 nhom tu data/categories.csv)``.
3. Ho tro chan ten mien goc va toan bo ten mien con (subdomain) bang ``NXDOMAIN``.
4. Cuong che SafeSearch (``forcesafesearch.google.com``, ``strict.bing.com``,
   ``safe.duckduckgo.com``) kiem chung duoc bang ``nslookup`` va trinh duyet.
5. Phat sinh su kien chuan 7 truong voi ``subject`` chi la ten mien cap 2 (NT2)
   va thong diep giai thich ly do + nguoi dat luat cho Tray UI (NT4).
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import logging
import re
import socket
import socketserver
import struct
import threading
import time
from collections import deque
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Self

from dnslib import CNAME, QTYPE, RCODE, RR, SOA, DNSRecord

from agent.timekeeper import VALID_EVENT_TYPES

LOGGER = logging.getLogger(__name__)

# Danh sach mien chan vinh vien (NT6): cong truong hoc, tong dai 111, bao ve tre em.
# Tuyet doi khong the bi ghi de boi danh sach chan hay danh muc trong Policy.
PERMANENT_EXEMPT_DOMAINS: frozenset[str] = frozenset(
    {
        "111.gov.vn",
        "tongdai111.vn",
        "bvtreem.gov.vn",
        "school.example.edu.vn",
        "moet.gov.vn",
    }
)

# Danh sach diem cuoi DNS-over-HTTPS (DoH) pho bien va ten mien canary (M3 / F2).
# Tra NXDOMAIN cho ``use-application-dns.net`` la tin hieu chuan Mozilla de tat DoH.
DOH_BLOCK_DOMAINS: frozenset[str] = frozenset(
    {
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
        "dns.google",
        "dns.google.com",
        "dns64.dns.google",
        "cloudflare-dns.com",
        "mozilla.cloudflare-dns.com",
        "one.one.one.one",
        "family.cloudflare-dns.com",
        "security.cloudflare-dns.com",
        "dns.quad9.net",
        "dns9.quad9.net",
        "dns10.quad9.net",
        "dns11.quad9.net",
        "doh.opendns.com",
        "dns.opendns.com",
        "doh.familyshield.opendns.com",
        "dns.adguard.com",
        "dns.adguard-dns.com",
        "dns.nextdns.io",
        "doh.cleanbrowsing.org",
        "doh.dns.sb",
        "doh.dns.apple.com",
        "doh.pub",
        "dns.alidns.com",
        "doh.mullvad.net",
        "dns.controld.com",
        "freedns.controld.com",
        "doh.tiar.app",
    }
)

# Cac ten mien dong hanh / rut gon / CDN cua cac nen tang pho bien.
# Khi phu huynh chan ten mien chinh (vd facebook.com, tiktok.com), tu dong chan luon
# cac bien the dong hanh de chong lach qua fb.com, youtu.be, tiktokv.com, fbcdn.net...
DOMAIN_COMPANION_ALIASES: dict[str, tuple[str, ...]] = {
    "facebook.com": ("fb.com", "fb.me", "m.me", "fbcdn.net", "fbsbx.com"),
    "tiktok.com": (
        "tiktokv.com",
        "tiktokcdn.com",
        "tiktokcdn-us.com",
        "tiktokcdn-eu.com",
        "tiktokcdn-in.com",
        "tiktokcdn-asia.com",
        "tiktokw.us",
        "tiktokw.eu",
        "ttlivecdn.com",
        "musical.ly",
        "byteoversea.com",
        "ttwstatic.com",
        "ibytedtos.com",
        "ibyteimg.com",
        "byteimg.com",
        "bytegecko.com",
        "sgsnssdk.com",
    ),
    "youtube.com": ("youtu.be", "ytimg.com", "googlevideo.com"),
    "instagram.com": ("instagr.am", "cdninstagram.com"),
    "x.com": ("twitter.com", "t.co", "twimg.com"),
    "twitter.com": ("x.com", "t.co", "twimg.com"),
    "roblox.com": ("rbxcdn.com", "roblox.gg"),
    "discord.com": ("discord.gg", "discordapp.com", "discordapp.net"),
}

# Anh xa DNS cuong che SafeSearch cho cac cong cu tim kiem pho bien (F2).
SAFESEARCH_TARGETS: dict[str, str] = {
    "google.com": "forcesafesearch.google.com",
    "www.google.com": "forcesafesearch.google.com",
    "m.google.com": "forcesafesearch.google.com",
    "images.google.com": "forcesafesearch.google.com",
    "encrypted.google.com": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    "search.brave.com": "forcesafe.search.brave.com",
    "yandex.com": "familysearch.yandex.ru",
    "www.yandex.com": "familysearch.yandex.ru",
}

# Phu toan bo ten mien khu vuc cua Google (google.co.uk, google.com.sg, images.google.jp...).
_GOOGLE_SAFESEARCH_RE = re.compile(
    r"^(?:(?:www|m|images|video|encrypted)\.)?google\.(?:com|co\.[a-z]{2}|com\.[a-z]{2}|[a-z]{2})$"
)


def resolve_safesearch_target(domain: str) -> str | None:
    """Tra ve ten mien SafeSearch dich neu ``domain`` la cong cu tim kiem can ep SafeSearch."""
    direct = SAFESEARCH_TARGETS.get(domain)
    if direct is not None:
        return direct
    if _GOOGLE_SAFESEARCH_RE.fullmatch(domain):
        return "forcesafesearch.google.com"
    return None


CATEGORY_LABELS_VI: dict[str, str] = {
    "education": "Giáo dục",
    "entertainment": "Giải trí",
    "social": "Mạng xã hội",
    "games": "Trò chơi",
    "inappropriate": "Không phù hợp lứa tuổi",
    "unclassified": "Chưa phân loại",
    "doh": "DNS-over-HTTPS",
}

# Hau to cong cong 2 cap pho bien de cat dung ten mien cap 2 (NT2).
_TWO_PART_PUBLIC_SUFFIXES: frozenset[str] = frozenset(
    {
        "edu.vn",
        "gov.vn",
        "com.vn",
        "net.vn",
        "org.vn",
        "ac.vn",
        "info.vn",
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.au",
        "edu.au",
        "gov.au",
        "co.jp",
    }
)

_FORBIDDEN_URL_TOKENS = ("http://", "https://", "/", "\\", "?", "&")
MAX_DNS_PACKET_BYTES = 4096
_MAX_RECENT_QUERIES_CACHE = 4096

DecisionAction = Literal["allow", "block", "safesearch"]
UpstreamForwardFn = Callable[[bytes], bytes]


def _format_utc_iso(dt_utc: datetime) -> str:
    """Chuan hoa thoi gian ve chuoi UTC ISO-8601."""
    return dt_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def normalize_domain(raw: str) -> str:
    """Chuan hoa ten mien ve chu thuong ASCII/Punycode, loai bo URL va ky tu dieu khien."""
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253 or cleaned.startswith("."):
        return ""
    if any(tok in cleaned for tok in _FORBIDDEN_URL_TOKENS):
        return ""
    if any(ord(ch) < 33 or ord(ch) == 127 for ch in cleaned):
        return ""
    if any(ord(ch) > 126 for ch in cleaned):
        try:
            cleaned = cleaned.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return ""
    if not cleaned or len(cleaned) > 253:
        return ""
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
        return ""
    labels = cleaned.split(".")
    if any(not label or len(label) > 63 for label in labels):
        return ""
    return cleaned


def extract_second_level_domain(domain: str) -> str:
    """Rut gon ten mien ve ten mien cap 2 theo nguyen tac toi thieu du lieu (NT2).

    Vi du:
    - ``sub.example.com`` -> ``example.com``
    - ``uet.vnu.edu.vn`` -> ``vnu.edu.vn``
    - ``111.gov.vn`` -> ``111.gov.vn``
    """
    normalized = normalize_domain(domain)
    if not normalized:
        return ""
    parts = [p for p in normalized.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail_two = f"{parts[-2]}.{parts[-1]}"
    if tail_two in _TWO_PART_PUBLIC_SUFFIXES:
        return ".".join(parts[-3:])
    return tail_two


def _iter_domain_suffixes(domain: str) -> list[str]:
    """Sinh danh sach ten mien va cac ten mien cha (de khop ca domain + subdomain)."""
    parts = domain.split(".")
    return [".".join(parts[idx:]) for idx in range(len(parts))]


def matches_domain_set(domain: str, domain_set: frozenset[str]) -> str | None:
    """Kiem tra ``domain`` co khop chinh xac hoac la subdomain cua tap ``domain_set`` khong."""
    if not domain or not domain_set:
        return None
    for candidate in _iter_domain_suffixes(domain):
        if candidate in domain_set:
            return candidate
    return None


def lookup_domain_category(
    domain: str, category_map: dict[str, str]
) -> tuple[str | None, str | None]:
    """Tra cuu danh muc cua ten mien (hoac ten mien cha) trong bang ``categories.csv``."""
    if not domain or not category_map:
        return None, None
    for candidate in _iter_domain_suffixes(domain):
        cat = category_map.get(candidate)
        if cat is not None:
            return candidate, cat
    return None, None


def load_categories_csv(csv_path: str | Path) -> dict[str, str]:
    """Nap tep CSV phan loai ten mien (cot ``domain,category`` nhu ``data/categories.csv``)."""
    path = Path(csv_path)
    mapping: dict[str, str] = {}
    if not path.exists():
        return mapping
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            dom = normalize_domain(str(row.get("domain") or ""))
            cat = str(row.get("category") or "").strip().lower()
            if dom and cat:
                mapping[dom] = cat
    LOGGER.info("[L2][agent ] Loaded %d categorized domains from %s", len(mapping), path)
    return mapping


def _default_categories_csv_path() -> Path:
    """Duong dan mac dinh toi ``data/categories.csv`` trong repo du an."""
    return Path(__file__).resolve().parents[1] / "data" / "categories.csv"


@dataclass(frozen=True)
class DNSPolicy:
    """Phan quy tac loc DNS trich tu Policy JSON (docs/CONTRACT.md)."""

    policy_id: str = "pol_default"
    policy_version: int = 0
    child_id: str = "ch_unknown"
    set_by: str = "Phụ huynh"
    blocked: frozenset[str] = frozenset()
    allowed: frozenset[str] = frozenset()
    blocked_categories: frozenset[str] = frozenset({"games", "social", "inappropriate"})
    exempt: frozenset[str] = PERMANENT_EXEMPT_DOMAINS
    safesearch: bool = True
    block_doh: bool = True

    @classmethod
    def from_policy_dict(cls, raw: dict[str, Any]) -> DNSPolicy:
        """Doc va chuan hoa truong ``domain_rules``, ``exempt``, ``safesearch`` tu Policy JSON."""
        domain_rules = raw.get("domain_rules") or {}

        raw_blocked = {
            dom
            for item in (domain_rules.get("blocked") or [])
            if (dom := normalize_domain(str(item)))
        }
        raw_allowed = {
            dom
            for item in (domain_rules.get("allowed") or [])
            if (dom := normalize_domain(str(item)))
        }
        policy_exempt = frozenset(
            dom for item in (raw.get("exempt") or []) if (dom := normalize_domain(str(item)))
        )
        # Luon hop voi danh sach mien chan vinh vien NT6 de khong policy nao xoa duoc.
        exempt = PERMANENT_EXEMPT_DOMAINS | policy_exempt

        # Neu ten mien chinh duoc phep rieng (vd mo chan tiktok.com), cho phep luon cac
        # ten mien CDN/dong hanh (tru khi bi chan rieng) de trang khong bi treo trang tinh.
        expanded_allowed = set(raw_allowed)
        for dom in list(raw_allowed):
            for alias in DOMAIN_COMPANION_ALIASES.get(dom, ()):
                if alias not in raw_blocked:
                    expanded_allowed.add(alias)
        allowed = frozenset(expanded_allowed)

        # Tu dong mo rong cac ten mien dong hanh (vd chan tiktok.com -> chan tiktokv.com,
        # tiktokcdn.com; chan facebook.com -> chan fb.com, fbcdn.net) tru mien duoc phep/mien chan.
        expanded_blocked = set(raw_blocked)
        for dom in list(raw_blocked):
            if dom in allowed or dom in exempt:
                continue
            for alias in DOMAIN_COMPANION_ALIASES.get(dom, ()):
                if alias not in allowed and alias not in exempt:
                    expanded_blocked.add(alias)
        blocked = frozenset(expanded_blocked)

        blocked_cats_raw = domain_rules.get("blocked_categories")
        if blocked_cats_raw is None:
            blocked_categories = frozenset({"games", "social", "inappropriate"})
        else:
            blocked_categories = frozenset(
                str(cat).strip().lower() for cat in blocked_cats_raw if str(cat).strip()
            )

        set_by = str(raw.get("set_by") or "Phụ huynh").strip() or "Phụ huynh"
        return cls(
            policy_id=str(raw.get("policy_id", "pol_default")),
            policy_version=int(raw.get("policy_version", 0)),
            child_id=str(raw.get("child_id", "ch_unknown")),
            set_by=set_by,
            blocked=blocked,
            allowed=allowed,
            blocked_categories=blocked_categories,
            exempt=exempt,
            safesearch=bool(raw.get("safesearch", True)),
            block_doh=bool(raw.get("block_doh", True)),
        )


@dataclass(frozen=True)
class DNSDecision:
    """Ket qua quyet dinh loc mot truy van DNS."""

    action: DecisionAction
    domain: str
    rule: str
    reason: str
    safesearch_target: str | None = None
    matched_entry: str | None = None


@dataclass
class DNSFilterEngine:
    """Bo danh gia quy tac loc DNS, SafeSearch, DoH va tao su kien 7 truong."""

    device_id: str
    policy: DNSPolicy = field(default_factory=DNSPolicy)
    category_map: dict[str, str] = field(default_factory=dict)
    upstream_host: str = "1.1.1.1"
    upstream_port: int = 53
    upstream_timeout_sec: float = 2.0
    upstream_forward_fn: UpstreamForwardFn | None = None
    on_event: Callable[[dict[str, Any]], None] | None = None
    on_block: Callable[[dict[str, str]], None] | None = None
    query_dedup_sec: float = 0.0
    max_qps: int = 300
    max_upstream_ttl_sec: int = 15
    monotonic_fn: Callable[[], float] = time.monotonic
    wall_clock_fn: Callable[[], datetime] = field(default_factory=lambda: lambda: datetime.now(UTC))

    def __post_init__(self) -> None:
        self._lock = threading.RLock()
        self._last_block: dict[str, str] | None = None
        self._recent_queries_mono: dict[str, float] = {}
        self._recent_domain_ips: dict[str, dict[str, float]] = {}
        self._qps_window: deque[float] = deque()
        if isinstance(self.policy, dict):
            self.policy = DNSPolicy.from_policy_dict(self.policy)
        if not self.category_map:
            default_csv = _default_categories_csv_path()
            if default_csv.exists():
                self.category_map = load_categories_csv(default_csv)

    def update_policy(self, policy: DNSPolicy | dict[str, Any]) -> None:
        """Nap nong chinh sach DNS moi khong can khoi dong lai DNS Proxy (L2)."""
        new_policy = policy if isinstance(policy, DNSPolicy) else DNSPolicy.from_policy_dict(policy)
        with self._lock:
            old_version = self.policy.policy_version
            self.policy = new_policy
        LOGGER.info(
            "[L2][agent ] Policy v%s -> v%s applied to dnsproxy (blocked=%d, cats=%d, safesearch=%s)",
            old_version,
            new_policy.policy_version,
            len(new_policy.blocked),
            len(new_policy.blocked_categories),
            new_policy.safesearch,
        )

    def load_categories(self, csv_path: str | Path, *, merge: bool = False) -> int:
        """Nap (hoac gop) bang phan loai ten mien tu tep CSV."""
        loaded = load_categories_csv(csv_path)
        with self._lock:
            if merge:
                self.category_map.update(loaded)
            else:
                self.category_map = loaded
            return len(self.category_map)

    def get_last_block(self) -> dict[str, str] | None:
        """Tra ve thong tin chan ten mien gan nhat ``{subject, reason, set_by}``."""
        with self._lock:
            return dict(self._last_block) if self._last_block is not None else None

    def clear_last_block(self) -> None:
        """Xoa thong tin chan gan nhat."""
        with self._lock:
            self._last_block = None

    def _remember_resolved_ips(self, qname: str, parsed_reply: DNSRecord) -> None:
        """Ghi nho tam trong RAM cac IP cong khai vua phan giai cho ten mien cap 2.

        Chi luu trong RAM (khong ghi dia, khong gui Server - tuan thu NT2) de khi
        phu huynh chan lai ten mien ngay sau khi mo, Agent co the cat ngay socket
        TCP/QUIC dang mo toi cac IP do tren may tre.
        """
        dom_2ld = extract_second_level_domain(qname) or qname
        if not dom_2ld:
            return
        ips: list[str] = []
        for rr in (*parsed_reply.rr, *parsed_reply.ar):
            if rr.rtype in (QTYPE.A, QTYPE.AAAA):
                candidates = [str(rr.rdata).strip()]
            elif rr.rtype in (64, 65):  # SVCB / HTTPS RR may embed ipv4hint/ipv6hint
                candidates = re.findall(r"[0-9a-fA-F:.]+", str(rr.rdata))
            else:
                continue
            for raw_ip in candidates:
                if "." not in raw_ip and ":" not in raw_ip:
                    continue
                try:
                    addr = ipaddress.ip_address(raw_ip)
                except ValueError:
                    continue
                if addr.is_global:
                    ips.append(str(addr))
        if not ips:
            return
        now = self.monotonic_fn()
        with self._lock:
            if len(self._recent_domain_ips) >= 256 and dom_2ld not in self._recent_domain_ips:
                oldest = min(
                    self._recent_domain_ips,
                    key=lambda k: max(self._recent_domain_ips[k].values(), default=0.0),
                )
                self._recent_domain_ips.pop(oldest, None)
            bucket = self._recent_domain_ips.setdefault(dom_2ld, {})
            for ip_str in ips:
                bucket[ip_str] = now
            if len(bucket) > 64:
                for old_ip, _ in sorted(bucket.items(), key=lambda kv: kv[1])[: len(bucket) - 64]:
                    bucket.pop(old_ip, None)

    def get_recent_ips_for_domains(
        self, domains: set[str] | frozenset[str] | list[str], *, max_age_sec: float = 1800.0
    ) -> list[str]:
        """Lay danh sach IP cong khai gan day cua cac ten mien vua bi chan (de cat socket cu)."""
        now = self.monotonic_fn()
        targets: set[str] = set()
        for raw_dom in domains:
            dom = normalize_domain(str(raw_dom))
            if not dom:
                continue
            dom_2ld = extract_second_level_domain(dom) or dom
            targets.add(dom)
            targets.add(dom_2ld)
            for alias in DOMAIN_COMPANION_ALIASES.get(dom, ()):
                targets.add(alias)
        found: set[str] = set()
        with self._lock:
            for dom in targets:
                bucket = self._recent_domain_ips.get(dom)
                if not bucket:
                    continue
                for ip_str, seen_at in list(bucket.items()):
                    if (now - seen_at) <= max_age_sec:
                        found.add(ip_str)
                    else:
                        bucket.pop(ip_str, None)
        return sorted(found)

    def resolve_upstream_ips_best_effort(self, domain: str) -> list[str]:
        """Tra cuu nhanh A/AAAA tu upstream cho ten mien vua chan neu chua co IP trong RAM."""
        dom = normalize_domain(domain)
        if not dom:
            return []
        found: set[str] = set()
        for host in (dom, f"www.{dom}"):
            for qtype in ("A", "AAAA"):
                try:
                    req = DNSRecord.question(host, qtype)
                    raw_up = self._forward_upstream(req.pack(), req.header.id, expected_qname=host)
                    parsed = DNSRecord.parse(raw_up)
                    for rr in parsed.rr:
                        if rr.rtype in (QTYPE.A, QTYPE.AAAA):
                            addr = ipaddress.ip_address(str(rr.rdata).strip())
                            if addr.is_global:
                                found.add(str(addr))
                except Exception as exc:  # noqa: BLE001 - best-effort fallback
                    LOGGER.debug("[L3][agent ] Fallback IP lookup skipped for %s: %s", host, exc)
        return sorted(found)

    def evaluate_domain(self, raw_domain: str) -> DNSDecision:
        """Danh gia mot ten mien theo thu tu uu tien chuan.

        Thu tu uu tien:
        1. Mien chan (Exempt - bao gom danh sach vinh vien NT6)
        2. Cho phep rieng (Allowed)
        3. Chan rieng (Blocked)
        4. Chan DoH endpoints / canary (M3)
        5. Nhom danh muc bi chan (categories.csv)
        6. Cuong che SafeSearch (neu bat)
        7. Cho phep mac dinh
        """
        domain = normalize_domain(raw_domain)
        if not domain:
            return DNSDecision(
                action="allow",
                domain="",
                rule="invalid",
                reason="Tên miền trống hoặc không hợp lệ",
            )

        with self._lock:
            policy = self.policy
            categories = self.category_map

        # 1. Mien chan (Exempt > tat ca quy tac khac - NT6).
        exempt_match = matches_domain_set(domain, policy.exempt)
        if exempt_match is not None:
            return DNSDecision(
                action="allow",
                domain=domain,
                rule="exempt",
                reason="Thuộc danh sách miễn chặn an toàn",
                matched_entry=exempt_match,
            )

        # 2. Doi pho DNS-over-HTTPS (DoH) va canary (dat truoc Allowed de khong bi vo tinh tat).
        matched_cat_domain, category = lookup_domain_category(domain, categories)
        if policy.block_doh:
            doh_match = matches_domain_set(domain, DOH_BLOCK_DOMAINS)
            if doh_match is not None or category == "doh":
                return DNSDecision(
                    action="block",
                    domain=domain,
                    rule="doh",
                    reason="Chặn DNS-over-HTTPS để bảo đảm bộ lọc hoạt động an toàn",
                    matched_entry=doh_match or matched_cat_domain,
                )

        allowed_match = matches_domain_set(domain, policy.allowed)
        blocked_match = matches_domain_set(domain, policy.blocked)

        # 3. Cuong che SafeSearch (F2) - khong bi vo hieu hoa khi phu huynh them google.com vao allowed.
        safesearch_target = resolve_safesearch_target(domain) if policy.safesearch else None
        if safesearch_target is not None and (blocked_match is None or allowed_match is not None):
            return DNSDecision(
                action="safesearch",
                domain=domain,
                rule="safesearch",
                reason="Bật tìm kiếm an toàn SafeSearch",
                safesearch_target=safesearch_target,
            )

        # 4. Cho phep rieng (Allowed > Blocked & Category).
        if allowed_match is not None:
            return DNSDecision(
                action="allow",
                domain=domain,
                rule="allowed",
                reason="Thuộc danh sách tên miền được phép",
                matched_entry=allowed_match,
            )

        # 5. Chan rieng (Blocked).
        if blocked_match is not None:
            return DNSDecision(
                action="block",
                domain=domain,
                rule="blocked",
                reason="Tên miền nằm trong danh sách bị chặn",
                matched_entry=blocked_match,
            )

        # 6. Chan theo 6 nhom danh muc tu categories.csv.
        if category is not None and category in policy.blocked_categories:
            label_vi = CATEGORY_LABELS_VI.get(category, category)
            return DNSDecision(
                action="block",
                domain=domain,
                rule=f"category:{category}",
                reason=f"Trang thuộc nhóm danh mục bị chặn ({label_vi})",
                matched_entry=matched_cat_domain,
            )

        # 7. Mac dinh cho phep.
        return DNSDecision(
            action="allow",
            domain=domain,
            rule="default",
            reason="Được phép truy cập",
        )

    def _emit_event(self, event_type: str, domain: str, policy: DNSPolicy) -> None:
        """Tao va gui su kien 7 truong toi thieu (subject = ten mien cap 2)."""
        if event_type not in VALID_EVENT_TYPES:
            return
        subject = extract_second_level_domain(domain)
        if not subject:
            return

        if event_type == "domain_query" and self.query_dedup_sec > 0.0:
            now_mono = self.monotonic_fn()
            with self._lock:
                last_ts = self._recent_queries_mono.get(subject)
                if last_ts is not None and (now_mono - last_ts) < self.query_dedup_sec:
                    return
                # Gioi han kich thuoc bang dedup de chong tan cong tran RAM bang ten mien ngau nhien.
                if len(self._recent_queries_mono) >= _MAX_RECENT_QUERIES_CACHE:
                    cutoff = now_mono - self.query_dedup_sec
                    self._recent_queries_mono = {
                        k: ts for k, ts in self._recent_queries_mono.items() if ts >= cutoff
                    }
                    if len(self._recent_queries_mono) >= _MAX_RECENT_QUERIES_CACHE:
                        self._recent_queries_mono.clear()
                self._recent_queries_mono[subject] = now_mono

        event = {
            "ts": _format_utc_iso(self.wall_clock_fn()),
            "device_id": self.device_id,
            "child_id": policy.child_id,
            "type": event_type,
            "subject": subject,
            "duration_sec": 0,
            "policy_id": policy.policy_id,
        }
        if self.on_event is not None:
            self.on_event(event)

    def _forward_upstream(
        self,
        raw_query: bytes,
        expected_txid: int,
        expected_qname: str | None = None,
    ) -> bytes:
        """Chuyen tiep goi DNS toi may chu upstream va kiem tra khop txid + qname.

        Ly do bao mat: Kiem tra ``reply.header.id == expected_txid`` va ten mien truy van
        giup chong chap nhan goi DNS phan hoi gia mao (off-path spoofing).
        """
        if self.upstream_forward_fn is not None:
            raw_reply = self.upstream_forward_fn(raw_query)
        else:
            family = socket.AF_INET6 if ":" in self.upstream_host else socket.AF_INET
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(self.upstream_timeout_sec)
                # Dung sock.connect() de nhan OS tu loai bo goi UDP gia mao tu IP/port khac.
                sock.connect((self.upstream_host, self.upstream_port))
                sock.sendall(raw_query)
                raw_reply = sock.recv(4096)

        parsed_reply = DNSRecord.parse(raw_reply)
        if parsed_reply.header.id != expected_txid:
            raise ValueError("Upstream DNS reply transaction ID mismatch")
        if expected_qname and parsed_reply.questions:
            reply_qname = normalize_domain(str(parsed_reply.q.qname))
            if reply_qname != normalize_domain(expected_qname):
                raise ValueError("Upstream DNS reply question mismatch")
        return raw_reply

    def _build_safesearch_reply(self, request: DNSRecord, target_domain: str) -> bytes:
        """Tao ban ghi DNS CNAME + A/AAAA anh xa cong cu tim kiem sang SafeSearch."""
        reply = request.reply()
        reply.header.ra = 1
        qname = request.q.qname
        qtype = request.q.qtype
        target_fqdn = target_domain.rstrip(".") + "."

        reply.add_answer(RR(qname, QTYPE.CNAME, rdata=CNAME(target_fqdn), ttl=300))

        # Phan giai them ban ghi A/AAAA cua target tu upstream de nslookup va trinh duyet dung ngay.
        if qtype in (QTYPE.A, QTYPE.AAAA, QTYPE.ANY):
            target_qtype = QTYPE.AAAA if qtype == QTYPE.AAAA else QTYPE.A
            upstream_req = DNSRecord.question(target_fqdn, QTYPE[target_qtype])
            try:
                raw_up = self._forward_upstream(
                    upstream_req.pack(), upstream_req.header.id, expected_qname=target_domain
                )
                parsed_up = DNSRecord.parse(raw_up)
                for rr in parsed_up.rr:
                    reply.add_answer(rr)
            except Exception as exc:  # noqa: BLE001 - van giu CNAME neu upstream cham/loi
                LOGGER.warning(
                    "[L3][agent ] SafeSearch upstream lookup for %s failed: %s",
                    target_domain,
                    exc,
                )
        return reply.pack()

    def _check_qps_limit(self) -> bool:
        """Gioi han tan suat truy van DNS moi giay de chong tan cong DoS flood cuc bo (CWE-770)."""
        if self.max_qps <= 0:
            return True
        now = self.monotonic_fn()
        with self._lock:
            cutoff = now - 1.0
            while self._qps_window and self._qps_window[0] < cutoff:
                self._qps_window.popleft()
            if len(self._qps_window) >= self.max_qps:
                return False
            self._qps_window.append(now)
            return True

    def handle_dns_packet(self, raw_packet: bytes) -> bytes:
        """Xu ly 1 goi tin truy van DNS dang bytes va tra ve goi tin phan hoi."""
        if not raw_packet or len(raw_packet) > MAX_DNS_PACKET_BYTES:
            return b""
        try:
            request = DNSRecord.parse(raw_packet)
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("[L3][agent ] Malformed DNS packet ignored: %s", exc)
            return b""

        if not self._check_qps_limit():
            reply = request.reply()
            reply.header.rcode = RCODE.REFUSED
            return reply.pack()

        if not request.questions:
            reply = request.reply()
            reply.header.rcode = RCODE.FORMERR
            return reply.pack()

        qname = normalize_domain(str(request.q.qname))
        with self._lock:
            policy = self.policy

        decision = self.evaluate_domain(qname)

        if decision.action == "block":
            reply = request.reply()
            reply.header.ra = 1
            reply.header.rcode = RCODE.NXDOMAIN
            # Gan SOA negative TTL 5s de khi phu huynh bam Mo chan, Windows/Chrome khong giu
            # cache NXDOMAIN cu hang chuc phut gay treo/khong mo lai duoc trang web.
            reply.add_auth(
                RR(
                    request.q.qname,
                    QTYPE.SOA,
                    rdata=SOA("ns.ogk.local.", "parent.ogk.local.", (1, 60, 15, 300, 5)),
                    ttl=5,
                )
            )

            subject_2ld = extract_second_level_domain(qname) or qname
            block_info = {
                "subject": subject_2ld,
                "reason": decision.reason,
                "set_by": policy.set_by,
            }
            with self._lock:
                self._last_block = block_info
            if self.on_block is not None:
                self.on_block(block_info)
            self._emit_event("blocked_domain", qname, policy)
            LOGGER.info(
                "[L3][agent ] Blocked domain %s by rule %s (set_by=%s)",
                qname,
                decision.rule,
                policy.set_by,
            )
            return reply.pack()

        if decision.action == "safesearch" and decision.safesearch_target:
            self._emit_event("domain_query", qname, policy)
            LOGGER.info(
                "[L3][agent ] Enforced SafeSearch: %s -> %s",
                qname,
                decision.safesearch_target,
            )
            return self._build_safesearch_reply(request, decision.safesearch_target)

        # Cho phep -> chuyen tiep toi upstream DNS (1.1.1.1:53 hoac tuy chon) va kiem tra CNAME cloaking.
        try:
            raw_upstream = self._forward_upstream(
                raw_packet, request.header.id, expected_qname=qname
            )
            parsed_up = DNSRecord.parse(raw_upstream)
            for rr in parsed_up.rr:
                if rr.rtype == QTYPE.CNAME:
                    cname_target = normalize_domain(str(rr.rdata))
                    if cname_target:
                        cname_decision = self.evaluate_domain(cname_target)
                        if cname_decision.action == "block":
                            blocked_reply = request.reply()
                            blocked_reply.header.ra = 1
                            blocked_reply.header.rcode = RCODE.NXDOMAIN
                            blocked_reply.add_auth(
                                RR(
                                    request.q.qname,
                                    QTYPE.SOA,
                                    rdata=SOA(
                                        "ns.ogk.local.", "parent.ogk.local.", (1, 60, 15, 300, 5)
                                    ),
                                    ttl=5,
                                )
                            )
                            subject_2ld = extract_second_level_domain(cname_target) or qname
                            block_info = {
                                "subject": subject_2ld,
                                "reason": f"{cname_decision.reason} (phát hiện chuyển hướng CNAME)",
                                "set_by": policy.set_by,
                            }
                            with self._lock:
                                self._last_block = block_info
                            if self.on_block is not None:
                                self.on_block(block_info)
                            self._emit_event("blocked_domain", cname_target, policy)
                            LOGGER.info(
                                "[L3][agent ] Blocked CNAME cloaking %s -> %s (rule=%s)",
                                qname,
                                cname_target,
                                cname_decision.rule,
                            )
                            return blocked_reply.pack()
            # Ghi nho IP vua phan giai trong RAM de cat ket noi dang mo neu bi chan lai sau do.
            self._remember_resolved_ips(qname, parsed_up)
            # Gioi han TTL ban ghi chuyen tiep toi da 15s de khi phu huynh chan lai trang web
            # (vd sau khi tung mo chan tiktok.com), trinh duyet khong giu cache IP cu 5-30 phut.
            if self.max_upstream_ttl_sec > 0:
                ttl_capped = False
                for rr in parsed_up.rr:
                    if rr.ttl > self.max_upstream_ttl_sec:
                        rr.ttl = self.max_upstream_ttl_sec
                        ttl_capped = True
                if ttl_capped:
                    raw_upstream = parsed_up.pack()
            self._emit_event("domain_query", qname, policy)
            return raw_upstream
        except Exception as exc:  # noqa: BLE001
            LOGGER.warning("[L3][agent ] Upstream DNS error for %s: %s", qname, exc)
            reply = request.reply()
            reply.header.ra = 1
            reply.header.rcode = RCODE.SERVFAIL
            return reply.pack()


class _PooledDNSUDPServer(socketserver.UDPServer):
    """UDP Server dung ThreadPool + Semaphore gioi han hang doi de chong DoS (CWE-400)."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        engine: DNSFilterEngine,
        max_workers: int = 32,
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        self.engine = engine
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="ogk-dns-udp")
        self._inflight = threading.BoundedSemaphore(max(max_workers * 2, 16))
        super().__init__(server_address, _DNSUDPHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._inflight.acquire(blocking=False):
            # Bo goi thua ngay lap tuc khi hang doi da day de tranh tran RAM do flood.
            self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._handle_in_worker, request, client_address)
        except RuntimeError:
            self._inflight.release()
            self.shutdown_request(request)

    def _handle_in_worker(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:  # noqa: BLE001 - worker boundary delegates to socketserver.handle_error
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._inflight.release()

    def server_close(self) -> None:
        super().server_close()
        self._pool.shutdown(wait=False, cancel_futures=True)


class _DNSUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        raw_packet, sock = self.request
        server: _PooledDNSUDPServer = self.server  # type: ignore[assignment]
        response = server.engine.handle_dns_packet(raw_packet)
        if response:
            sock.sendto(response, self.client_address)


class _PooledDNSTCPServer(socketserver.TCPServer):
    """TCP/53 DNS Server (RFC 1035) ho tro goi tin lon va chong bypass bang DNS-over-TCP."""

    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        engine: DNSFilterEngine,
        max_workers: int = 16,
    ) -> None:
        self.address_family = socket.AF_INET6 if ":" in server_address[0] else socket.AF_INET
        self.engine = engine
        self._pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="ogk-dns-tcp")
        self._inflight = threading.BoundedSemaphore(max(max_workers * 2, 8))
        super().__init__(server_address, _DNSTCPHandler)

    def process_request(self, request: Any, client_address: Any) -> None:
        if not self._inflight.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            self._pool.submit(self._handle_in_worker, request, client_address)
        except RuntimeError:
            self._inflight.release()
            self.shutdown_request(request)

    def _handle_in_worker(self, request: Any, client_address: Any) -> None:
        try:
            self.finish_request(request, client_address)
        except Exception:  # noqa: BLE001
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)
            self._inflight.release()

    def server_close(self) -> None:
        super().server_close()
        self._pool.shutdown(wait=False, cancel_futures=True)


class _DNSTCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        conn.settimeout(3.0)
        hdr = conn.recv(2)
        if len(hdr) < 2:
            return
        msg_len = struct.unpack("!H", hdr)[0]
        if msg_len == 0 or msg_len > MAX_DNS_PACKET_BYTES:
            return
        chunks: list[bytes] = []
        remaining = msg_len
        while remaining > 0:
            chunk = conn.recv(remaining)
            if not chunk:
                return
            chunks.append(chunk)
            remaining -= len(chunk)
        server: _PooledDNSTCPServer = self.server  # type: ignore[assignment]
        response = server.engine.handle_dns_packet(b"".join(chunks))
        if response:
            conn.sendall(struct.pack("!H", len(response)) + response)


class DNSProxyServer:
    """May chu DNS Proxy UDP (+ tuy chon TCP/53 & IPv6) tai ``127.0.0.1:53``."""

    def __init__(
        self,
        engine: DNSFilterEngine,
        *,
        listen_host: str = "127.0.0.1",
        listen_port: int = 53,
        max_workers: int = 32,
        enable_tcp: bool = False,
    ) -> None:
        # Chong vong lap DNS vo tan neu cau hinh nham upstream trung voi chinh proxy.
        if (
            listen_port != 0
            and listen_host == engine.upstream_host
            and listen_port == engine.upstream_port
        ):
            raise ValueError("DNS upstream khong duoc trung voi dia chi lang nghe cua DNS Proxy")
        self.engine = engine
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.max_workers = max_workers
        self.enable_tcp = enable_tcp
        self._server: _PooledDNSUDPServer | None = None
        self._ipv6_server: _PooledDNSUDPServer | None = None
        self._tcp_server: _PooledDNSTCPServer | None = None
        self._ipv6_tcp_server: _PooledDNSTCPServer | None = None
        self._thread: threading.Thread | None = None
        self._ipv6_thread: threading.Thread | None = None
        self._tcp_thread: threading.Thread | None = None
        self._ipv6_tcp_thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        """Cong UDP thuc te ma DNS Proxy dang lang nghe (huu ich khi dung port=0)."""
        if self._server is None:
            return self.listen_port
        return int(self._server.server_address[1])

    @property
    def is_running(self) -> bool:
        return self._server is not None and self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Khoi dong DNS Proxy UDP (va TCP neu bat) tren luong nen daemon."""
        if self.is_running:
            return
        self._server = _PooledDNSUDPServer(
            (self.listen_host, self.listen_port),
            self.engine,
            max_workers=self.max_workers,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.2},
            name="ogk-dnsproxy-udp",
            daemon=True,
        )
        self._thread.start()
        # Neu dang lang nghe IPv4 loopback, mo them UDP IPv6 ::1 (best-effort) de
        # khop voi cau hinh IPv6 DNS ::1 tren Windows (tranh timeout khi trinh duyet hoi IPv6).
        if self.listen_host == "127.0.0.1" and socket.has_ipv6:
            try:
                self._ipv6_server = _PooledDNSUDPServer(
                    ("::1", self.bound_port),
                    self.engine,
                    max_workers=max(8, self.max_workers // 2),
                )
                self._ipv6_thread = threading.Thread(
                    target=self._ipv6_server.serve_forever,
                    kwargs={"poll_interval": 0.2},
                    name="ogk-dnsproxy-udp6",
                    daemon=True,
                )
                self._ipv6_thread.start()
            except OSError:
                self._ipv6_server = None
                self._ipv6_thread = None
        if self.enable_tcp:
            self._tcp_server = _PooledDNSTCPServer(
                (self.listen_host, self.bound_port),
                self.engine,
                max_workers=max(8, self.max_workers // 2),
            )
            self._tcp_thread = threading.Thread(
                target=self._tcp_server.serve_forever,
                kwargs={"poll_interval": 0.2},
                name="ogk-dnsproxy-tcp",
                daemon=True,
            )
            self._tcp_thread.start()
            if self.listen_host == "127.0.0.1" and socket.has_ipv6:
                try:
                    self._ipv6_tcp_server = _PooledDNSTCPServer(
                        ("::1", self.bound_port),
                        self.engine,
                        max_workers=max(8, self.max_workers // 2),
                    )
                    self._ipv6_tcp_thread = threading.Thread(
                        target=self._ipv6_tcp_server.serve_forever,
                        kwargs={"poll_interval": 0.2},
                        name="ogk-dnsproxy-tcp6",
                        daemon=True,
                    )
                    self._ipv6_tcp_thread.start()
                except OSError:
                    self._ipv6_tcp_server = None
                    self._ipv6_tcp_thread = None
        LOGGER.info(
            "[L1][agent ] DNS Proxy listening on %s:%d (udp=True, tcp=%s, upstream=%s:%d)",
            self.listen_host,
            self.bound_port,
            self.enable_tcp,
            self.engine.upstream_host,
            self.engine.upstream_port,
        )

    def stop(self) -> None:
        """Dung DNS Proxy sach se va giai phong cong UDP/TCP."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._ipv6_server is not None:
            self._ipv6_server.shutdown()
            self._ipv6_server.server_close()
            self._ipv6_server = None
        if self._tcp_server is not None:
            self._tcp_server.shutdown()
            self._tcp_server.server_close()
            self._tcp_server = None
        if self._ipv6_tcp_server is not None:
            self._ipv6_tcp_server.shutdown()
            self._ipv6_tcp_server.server_close()
            self._ipv6_tcp_server = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        if self._ipv6_thread is not None:
            self._ipv6_thread.join(timeout=3.0)
            self._ipv6_thread = None
        if self._tcp_thread is not None:
            self._tcp_thread.join(timeout=3.0)
            self._tcp_thread = None
        if self._ipv6_tcp_thread is not None:
            self._ipv6_tcp_thread.join(timeout=3.0)
            self._ipv6_tcp_thread = None
        LOGGER.info("[L1][agent ] DNS Proxy stopped")

    def __enter__(self) -> Self:
        self.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.stop()


def main(argv: list[str] | None = None) -> int:
    """Chay doc lap DNS Proxy de kiem thu hoac demo M1/M3/L3."""
    parser = argparse.ArgumentParser(description="OGK Local DNS Proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5353)
    parser.add_argument("--upstream-host", default="1.1.1.1")
    parser.add_argument("--upstream-port", type=int, default=53)
    parser.add_argument("--categories", type=Path, default=None)
    parser.add_argument("--block", action="append", default=[], help="Them ten mien chan thu")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cat_map = load_categories_csv(args.categories) if args.categories else {}
    policy = DNSPolicy.from_policy_dict({"domain_rules": {"blocked": args.block}})
    engine = DNSFilterEngine(
        device_id="dev_cli",
        policy=policy,
        category_map=cat_map,
        upstream_host=args.upstream_host,
        upstream_port=args.upstream_port,
    )
    with DNSProxyServer(engine, listen_host=args.host, listen_port=args.port):
        try:
            while True:
                time.sleep(1.0)
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

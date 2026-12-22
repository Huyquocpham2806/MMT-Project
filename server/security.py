"""Security primitives: Argon2id, JWT, CSRF, AES-GCM, Rate-limit, and IDOR checks."""

from __future__ import annotations

import base64
import hashlib
import secrets
import threading
import time
from collections import OrderedDict, deque
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from server.config import Settings
from server.models import Child, Device, Parent

# Argon2id is memory-hard, resisting GPU/ASIC brute-force attacks on leaked hashes.
_password_hasher = PasswordHasher()
# Precomputed dummy hash equalizes login response timing when email does not exist,
# mitigating timing-based parent account enumeration.
_DUMMY_PASSWORD_HASH = _password_hasher.hash("ogk-dummy-timing-equalizer-value")


def ensure_utc(dt: datetime) -> datetime:
    """Attach UTC tzinfo when SQLite returns a naive datetime object."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def hash_password(plain_password: str) -> str:
    """Hash a parent password with Argon2id and a unique random salt."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify an Argon2id password hash safely without leaking mismatch details."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except VerifyMismatchError:
        return False


def dummy_verify_password(plain_password: str) -> None:
    """Burn constant Argon2id work for unknown emails to resist timing enumeration."""
    verify_password(plain_password, _DUMMY_PASSWORD_HASH)


def sha256_hex(value: str) -> str:
    """Hash high-entropy secrets/tokens before storing them in SQLite."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def encrypt_secret(plaintext_b64: str, master_key: bytes) -> str:
    """Encrypt a per-device HMAC secret using AES-256-GCM before persisting to DB.

    Encrypting at rest prevents an attacker with read-only DB/backup access from
    extracting device HMAC secrets and forging policies.
    """
    nonce = secrets.token_bytes(12)
    aesgcm = AESGCM(master_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext_b64.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(token_b64: str, master_key: bytes) -> str:
    """Decrypt an AES-256-GCM encrypted per-device secret."""
    raw = base64.urlsafe_b64decode(token_b64.encode("ascii"))
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(master_key)
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")


def create_jwt(
    subject: str,
    token_type: str,
    extra_claims: dict[str, Any],
    settings: Settings,
    ttl: timedelta,
) -> str:
    """Mint a signed HS256 JWT with explicit token_type.

    Supported token types: 'session', 'child_view', 'device_access', 'device_refresh'.
    Explicit `typ` prevents token confusion (e.g., presenting a read-only child_view
    or refresh token as a parent session or device access token).
    """
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": subject,
        "typ": token_type,
        "iat": int(now.timestamp()),
        "exp": int((now + ttl).timestamp()),
        "jti": secrets.token_hex(12),
    }
    payload.update(extra_claims)
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


def decode_jwt(token: str, expected_type: str, settings: Settings) -> dict[str, Any]:
    """Decode and validate JWT signature, expiry, and expected token type."""
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
        ) from exc
    if payload.get("typ") != expected_type:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type",
        )
    return payload


def verify_csrf(header_token: str | None, expected_token: str) -> None:
    """Compare CSRF header against session token in constant time to stop CSRF."""
    if not header_token or not secrets.compare_digest(header_token, expected_token):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing CSRF token",
        )


def get_owned_child(db: Session, child_id: str, user: Parent) -> Child:
    """Fetch a Child enforcing `parent_id = user.id` at the DB query level (anti-IDOR).

    Filtering directly in the SQL WHERE clause guarantees a parent can never
    probe or mutate another family's child profile, even by guessing IDs.
    """
    query = db.query(Child).filter(Child.id == child_id)
    if user.role != "admin":
        query = query.filter(Child.parent_id == user.id)
    child = query.first()
    if child is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Child not found")
    return child


def get_owned_device(db: Session, device_id: str, user: Parent) -> Device:
    """Fetch a Device enforcing `parent_id = user.id` at the DB query level (anti-IDOR)."""
    query = db.query(Device).filter(Device.id == device_id)
    if user.role != "admin":
        query = query.filter(Device.parent_id == user.id)
    device = query.first()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    return device


class IpRateLimiter:
    """Thread-safe sliding-window per-IP rate limiter with bounded memory."""

    def __init__(
        self,
        max_requests: int = 30,
        window_sec: int = 60,
        max_tracked_ips: int = 10_000,
    ) -> None:
        self.max_requests = max_requests
        self.window_sec = window_sec
        self.max_tracked_ips = max(1, max_tracked_ips)
        # OrderedDict lets us evict the stalest IPs so spoofed-IP floods cannot OOM the server.
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def check(self, client_ip: str) -> None:
        """Raise HTTP 429 if client_ip exceeds max_requests within window_sec."""
        now = time.monotonic()
        cutoff = now - self.window_sec
        with self._lock:
            bucket = self._hits.get(client_ip)
            if bucket is None:
                if len(self._hits) >= self.max_tracked_ips:
                    # Drop oldest tracked IP bucket first to enforce strict memory ceiling.
                    self._hits.popitem(last=False)
                bucket = deque()
                self._hits[client_ip] = bucket
            else:
                self._hits.move_to_end(client_ip)

            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many requests, please try again later",
                )
            bucket.append(now)

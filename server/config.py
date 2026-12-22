"""Runtime configuration loaded strictly from environment variables."""

from __future__ import annotations

import base64
import os
import secrets
from dataclasses import dataclass

from common.logging_cfg import get_logger, log_flow

_logger = get_logger("ogk.server.config")


def _load_or_ephemeral_secret(env_name: str, env_mode: str) -> str:
    """Load a secret from env; in non-production dev/test generate an ephemeral key."""
    value = os.environ.get(env_name, "").strip()
    if value:
        return value
    if env_mode == "production":
        raise RuntimeError(f"Missing required environment variable: {env_name}")
    log_flow(
        _logger,
        0,
        "server",
        f"{env_name} not set; generated ephemeral dev secret for this process",
    )
    return secrets.token_urlsafe(32)


def _load_or_ephemeral_aes_key(env_name: str, env_mode: str) -> bytes:
    """Load a 32-byte AES-GCM key (base64url) from env or generate one for dev/test."""
    raw = os.environ.get(env_name, "").strip()
    if raw:
        key = base64.urlsafe_b64decode(raw.encode("ascii"))
        if len(key) != 32:
            raise RuntimeError(f"{env_name} must decode to exactly 32 bytes")
        return key
    if env_mode == "production":
        raise RuntimeError(f"Missing required environment variable: {env_name}")
    log_flow(
        _logger,
        0,
        "server",
        f"{env_name} not set; generated ephemeral dev AES-GCM key for this process",
    )
    return secrets.token_bytes(32)


@dataclass
class Settings:
    """Centralized server configuration."""

    env: str
    database_url: str
    jwt_secret: str
    master_key: bytes
    cookie_secure: bool
    session_ttl_hours: int = 12
    child_view_token_ttl_hours: int = 24
    access_token_ttl_min: int = 15
    refresh_token_ttl_days: int = 30
    enroll_code_ttl_min: int = 10
    login_max_failures: int = 5
    login_lockout_min: int = 15
    retention_days: int = 90


def load_settings() -> Settings:
    """Construct Settings from current process environment."""
    env_mode = os.environ.get("OGK_ENV", "development").strip().lower()
    db_url = os.environ.get("OGK_DATABASE_URL", "sqlite:///./ogk_server.db").strip()
    # Default to Secure cookies in production to prevent cleartext cookie interception.
    cookie_secure_raw = os.environ.get("OGK_COOKIE_SECURE")
    if cookie_secure_raw is None:
        cookie_secure = env_mode == "production"
    else:
        cookie_secure = cookie_secure_raw.strip().lower() == "true"
    return Settings(
        env=env_mode,
        database_url=db_url,
        jwt_secret=_load_or_ephemeral_secret("OGK_JWT_SECRET", env_mode),
        master_key=_load_or_ephemeral_aes_key("OGK_MASTER_KEY", env_mode),
        cookie_secure=cookie_secure,
    )

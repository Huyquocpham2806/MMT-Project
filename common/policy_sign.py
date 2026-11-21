"""Canonical JSON serialization and HMAC-SHA256 signing/verification for policies."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any


def canonical_policy_bytes(policy: dict[str, Any]) -> bytes:
    """Serialize a policy dict deterministically excluding the `hmac` field.

    Canonicalization ensures identical byte representation on both server and
    Windows agent regardless of dict insertion order or whitespace.
    """
    payload = {k: v for k, v in policy.items() if k != "hmac"}
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return encoded.encode("utf-8")


def sign_policy(policy: dict[str, Any], secret_b64: str) -> str:
    """Compute base64-encoded HMAC-SHA256 signature over canonical policy JSON.

    Uses a per-device 32-byte secret so a compromised key on one child device
    cannot forge policies for other devices.
    """
    key = base64.urlsafe_b64decode(secret_b64.encode("ascii"))
    digest = hmac.new(key, canonical_policy_bytes(policy), hashlib.sha256).digest()
    return base64.b64encode(digest).decode("ascii")


def verify_policy_hmac(policy: dict[str, Any], secret_b64: str) -> bool:
    """Verify policy HMAC-SHA256 in constant time to prevent timing side-channels."""
    provided = policy.get("hmac")
    if not isinstance(provided, str) or not provided:
        return False
    expected = sign_policy(policy, secret_b64)
    return hmac.compare_digest(provided.encode("ascii"), expected.encode("ascii"))

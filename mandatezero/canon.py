"""Canonical serialization + hashing primitives.

All cryptographic inputs (signed payloads, Merkle leaves, receipts) use a
RFC 8785-style canonical JSON subset: sorted keys, no whitespace, UTF-8.
This makes signatures and hashes deterministic across implementations.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


def canonical(obj: Any) -> bytes:
    """Deterministic JSON encoding: sorted keys, compact separators, UTF-8."""
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fingerprint(value: Any, length: int = 16) -> str:
    """Short non-reversible fingerprint of any JSON-able value (zero-PII logs)."""
    return sha256_hex(canonical(value))[:length]


def digest_value(salt: str, key: str, value: Any) -> bytes:
    """SD-JWT-style salted digest: SHA-256(salt | 0x1F | key | 0x1F | canonical(value))."""
    return sha256(salt.encode("utf-8") + b"\x1f" + key.encode("utf-8") + b"\x1f" + canonical(value))


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))

"""Ed25519 key management for the two principals in MandateZero:

- device-passkey key: the USER's device. Signs Intent Credentials. In
  production this lives in a secure enclave / WebAuthn authenticator; here it
  is an in-memory Ed25519 key standing in for the passkey ceremony.
- policy-proxy key: the MandateZero proxy. Signs violation receipts so that
  blocks are attributable and tamper-evident.
"""
from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .canon import b64u_encode


class Ed25519KeyPair:
    def __init__(self, private_key: Ed25519PrivateKey, label: str):
        self._key = private_key
        self.label = label
        self._pub_raw = private_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.kid = hashlib.sha256(self._pub_raw).hexdigest()[:16]

    @classmethod
    def generate(cls, label: str) -> "Ed25519KeyPair":
        return cls(Ed25519PrivateKey.generate(), label)

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)

    def verify(self, signature: bytes, data: bytes) -> bool:
        try:
            self._key.public_key().verify(signature, data)
            return True
        except Exception:
            return False

    def public_jwk(self) -> dict:
        return {
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": self.kid,
            "x": b64u_encode(self._pub_raw),
            "label": self.label,
        }

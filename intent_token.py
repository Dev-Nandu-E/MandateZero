"""MZ Intent Credential (MZ-IC v1).

A short-lived, Ed25519-signed token that mathematically binds the exact
constraints the user approved (max amount, recipient, data scope, TTL) before
any AI agent is allowed to touch a DPI rail.

Envelope format (compact, JOSE-style)::

    <b64u(header)>.<b64u(payload)>.<b64u(signature)>[.<b64u(disclosures)>]

- The signature covers header + payload bytes exactly.
- Sensitive constraint values (recipient VPA, data scope) are NOT stored in
  the payload in the clear. The payload only carries their salted SHA-256
  digests (SD-JWT-style selective disclosure). The unencoded ``disclosures``
  segment carries ``{salt, key, value}`` triples that must re-derive the
  signed digests at verification time.

Security properties:
- Any bit flip in payload or signature -> MZ-101 (Ed25519 verify fails).
- Token expires hard at ``exp`` -> MZ-102.
- An agent cannot substitute a different recipient or scope value: it would
  need to find a preimage of a signed digest -> MZ-105.
- Claims not disclosed stay hidden from everyone except the holder.
"""
from __future__ import annotations

import json
import secrets
import time
from dataclasses import dataclass
from typing import Any

from .canon import b64u_decode, b64u_encode, canonical, digest_value
from .keys import Ed25519KeyPair

ALG = "Ed25519"
TYP = "MZ-IC-v1"


class IntentError(Exception):
    """Structured failure raised during credential verification."""

    def __init__(self, code: str, detail: str):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass
class VerifiedIntent:
    payload: dict
    disclosed: dict
    jti: str
    exp: float
    ttl_remaining: float

    @property
    def constraints(self) -> dict:
        return self.payload.get("constraints", {})


def issue_intent_credential(
    claims: dict, sd_claims: dict, signing_key: Ed25519KeyPair
) -> tuple[str, list[dict], dict]:
    """Build and sign an Intent Credential.

    claims  : plain (non-sensitive) registered + application claims.
    sd_claims: {key: value} selectively-disclosed claims — only salted digests
               go into the signed payload.
    Returns (token, disclosures, signed_payload).
    """
    sd: dict[str, str] = {}
    disclosures: list[dict] = []
    for key in sorted(sd_claims):
        salt = secrets.token_hex(16)
        value = sd_claims[key]
        sd[key] = digest_value(salt, key, value).hex()
        disclosures.append({"salt": salt, "key": key, "value": value})

    payload = {**claims, "sd": sd}
    header = {"alg": ALG, "typ": TYP, "kid": signing_key.kid}
    signing_input = b64u_encode(canonical(header)) + "." + b64u_encode(canonical(payload))
    signature = signing_key.sign(signing_input.encode("ascii"))
    token = signing_input + "." + b64u_encode(signature)
    if disclosures:
        token += "." + b64u_encode(canonical(disclosures))
    return token, disclosures, payload


def verify_intent_credential(
    token: str, verifying_key: Ed25519KeyPair, now: float | None = None
) -> VerifiedIntent:
    """Fail-closed verification: signature, expiry, and disclosure digests."""
    now = time.time() if now is None else now
    parts = token.split(".")
    if len(parts) not in (3, 4):
        raise IntentError("MZ-100", "malformed token structure (expected 3 or 4 segments)")
    h64, p64, s64 = parts[0], parts[1], parts[2]
    try:
        header = json.loads(b64u_decode(h64))
        payload = json.loads(b64u_decode(p64))
        signature = b64u_decode(s64)
    except Exception as exc:  # noqa: BLE001 — any decode failure is a malformed token
        raise IntentError("MZ-100", f"undecodable token segment: {exc}") from exc

    if header.get("alg") != ALG or header.get("typ") != TYP:
        raise IntentError("MZ-100", f"unsupported header alg/typ: {header.get('alg')}/{header.get('typ')}")

    if not verifying_key.verify(signature, (h64 + "." + p64).encode("ascii")):
        raise IntentError("MZ-101", "Ed25519 signature verification failed")

    exp = payload.get("exp")
    iat = payload.get("iat")
    if not isinstance(exp, (int, float)) or now >= exp:
        raise IntentError("MZ-102", "intent credential expired or missing exp")
    if isinstance(iat, (int, float)) and now + 5 < iat:
        raise IntentError("MZ-102", "token issued in the future (clock skew too large)")

    disclosed: dict[str, Any] = {}
    if len(parts) == 4:
        try:
            disc_list = json.loads(b64u_decode(parts[3]))
        except Exception as exc:  # noqa: BLE001
            raise IntentError("MZ-104", f"undecodable disclosures segment: {exc}") from exc
        sd = payload.get("sd", {})
        for disc in disc_list:
            key = disc.get("key")
            if key in disclosed:
                raise IntentError("MZ-104", f"duplicate disclosure for '{key}'")
            expected = sd.get(key)
            if expected is None:
                raise IntentError("MZ-105", f"disclosure '{key}' is not covered by the signed digest set")
            if digest_value(disc["salt"], key, disc["value"]).hex() != expected:
                raise IntentError("MZ-105", f"disclosure '{key}' does not match its signed digest")
            disclosed[key] = disc["value"]

    return VerifiedIntent(
        payload=payload,
        disclosed=disclosed,
        jti=str(payload.get("jti", "")),
        exp=exp,
        ttl_remaining=max(0.0, float(exp) - now),
    )

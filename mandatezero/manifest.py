"""Intent Manifest: structured constraints derived from the user's request.

The natural-language prompt ("Pay my electricity bill if it's under ₹2,000 and
share my address proof with the provider") is parsed into machine-checkable
bounds. At approval time the user's passkey signs exactly these bounds, so any
later deviation by the agent is a provable violation, not an opinion.

NOTE: the prompt parser is intentionally small and deterministic — it exists
to make the demo reproducible. A production client would parse richer requests
(the trust guarantees come from what gets SIGNED, not from the parser).
"""
from __future__ import annotations

import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .canon import fingerprint

AMOUNT_RE = re.compile(r"(?:₹|rs\.?|inr)\s*([\d,]+(?:\.\d+)?)", re.IGNORECASE)
UNDER_RE = re.compile(
    r"(?:under|below|less\s+than|max(?:imum)?(?:\s+of)?|up\s+to)\s*(?:₹|rs\.?|inr)?\s*([\d,]+(?:\.\d+)?)",
    re.IGNORECASE,
)

SCOPE_KEYWORDS: list[tuple[str, str]] = [
    ("address proof", "address_proof"),
    ("income proof", "income_proof"),
    ("salary slip", "income_proof"),
    ("pan card", "pan_card"),
    ("aadhaar", "aadhaar"),
]
PROVIDER_KEYWORDS: list[tuple[str, str]] = [
    ("electricity", "BESCOM"),
    ("power", "BESCOM"),
]

# Mock merchant directory — production resolves this from a verified merchant
# registry at approval time, before the recipient VPA is ever signed.
MERCHANT_DIRECTORY: dict[str, str] = {
    "BESCOM": "bescom-bills@upi",
    "JIOBP": "jiobp-fuel@upi",
}

RAIL_FIELD_ALLOWLIST: dict[str, list[str]] = {
    "upi": ["payee_vpa", "amount_minor", "note", "bill_ref"],
    "digilocker": ["doc_type", "purpose", "requester_id"],
    "aa": ["fi_types", "purpose", "consent_duration_days"],
}

RAIL_ACTION: dict[str, str] = {"upi": "pay", "digilocker": "fetch_doc", "aa": "create_consent"}


@dataclass
class IntentManifest:
    manifest_id: str
    user_prompt: str
    rails: list[str]
    task: str
    constraints: dict[str, Any]
    created_at: float
    status: str = "PENDING_APPROVAL"
    recipient_mode: str = "verified_merchant"
    provider: str | None = None

    def constraint_fingerprint(self) -> str:
        return fingerprint(self.constraints)

    def to_dict(self) -> dict:
        return {
            "manifest_id": self.manifest_id,
            "user_prompt": self.user_prompt,
            "rails": self.rails,
            "task": self.task,
            "constraints": self.constraints,
            "created_at": self.created_at,
            "status": self.status,
            "recipient_mode": self.recipient_mode,
            "provider": self.provider,
            "constraint_fingerprint": self.constraint_fingerprint(),
        }


def parse_prompt(prompt: str) -> dict:
    text = prompt.lower()
    max_amount = None
    m = UNDER_RE.search(prompt) or AMOUNT_RE.search(prompt)
    if m:
        max_amount = float(m.group(1).replace(",", ""))
    return {
        "max_amount_rupees": max_amount,
        "data_scope": [tag for kw, tag in SCOPE_KEYWORDS if kw in text],
        "provider": next((code for kw, code in PROVIDER_KEYWORDS if kw in text), None),
    }


def build_manifest(
    user_prompt: str,
    rails: tuple[str, ...] = ("upi", "digilocker"),
    task: str = "pay_and_share",
    overrides: dict | None = None,
) -> IntentManifest:
    parsed = parse_prompt(user_prompt)
    overrides = overrides or {}
    if "data_scope" in overrides:
        parsed["data_scope"] = overrides["data_scope"]
    constraints = {
        "max_amount_minor": (
            int(round(parsed["max_amount_rupees"] * 100)) if parsed["max_amount_rupees"] else None
        ),
        "currency": "INR",
        "recipient_mode": "verified_merchant",
        "provider": parsed["provider"],
        "recipient_vpa": None,  # pinned from the merchant directory at approval
        "max_transactions": overrides.get("max_transactions", 4),
        "data_scope": parsed["data_scope"],
        "allowed_fields": sorted({f for r in rails for f in RAIL_FIELD_ALLOWLIST.get(r, [])}),
        "ttl_s": overrides.get("ttl_s", 120),
    }
    return IntentManifest(
        manifest_id="mz-man-" + uuid.uuid4().hex[:12],
        user_prompt=user_prompt,
        rails=list(rails),
        task=task,
        constraints=constraints,
        created_at=time.time(),
        provider=parsed["provider"],
    )

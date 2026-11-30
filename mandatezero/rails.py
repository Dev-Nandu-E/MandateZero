"""Mock DPI rails (sandbox-grade): UPI, Account Aggregator, DigiLocker.

These simulate the national rails behind the proxy. Each rail validates its
own basic schema and simulates a few milliseconds of RTT. The policy proxy
NEVER talks to a rail directly — it only forwards a payload that survived the
verification gate.
"""
from __future__ import annotations

import secrets
import time
import uuid
from datetime import datetime, timezone


class RailError(Exception):
    def __init__(self, code: str, detail: str):
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _require(payload: dict, keys: list[str]) -> None:
    missing = [k for k in keys if payload.get(k) is None]
    if missing:
        raise RailError("RAIL-400", f"missing required field(s): {', '.join(missing)}")


class UPIRail:
    name = "upi"
    actions = ("pay",)

    def pay(self, payload: dict) -> dict:
        _require(payload, ["payee_vpa", "amount_minor"])
        time.sleep(0.008)  # simulated rail RTT
        return {
            "rail": "upi",
            "action": "pay",
            "status": "SUCCESS",
            "txn_id": "UPI" + uuid.uuid4().hex[:10].upper(),
            "rrn": "".join(secrets.choice("0123456789") for _ in range(12)),
            "amount_minor": payload["amount_minor"],
            "payee_vpa": payload["payee_vpa"],
            "settled_ts": _now_iso(),
        }


class DigiLockerRail:
    name = "digilocker"
    actions = ("fetch_doc",)

    DOCS = {
        "address_proof": {"doc_id": "DL-ADDR-0001", "issued_by": "UIDAI (e-Aadhaar offline XML)"},
        "income_proof": {"doc_id": "DL-INC-0001", "issued_by": "Income Tax Dept (Form-16)"},
        "pan_card": {"doc_id": "DL-PAN-0001", "issued_by": "Income Tax Dept (PAN e-KYC)"},
        "aadhaar": {"doc_id": "DL-AA-0001", "issued_by": "UIDAI"},
    }

    def fetch_doc(self, payload: dict) -> dict:
        _require(payload, ["doc_type", "requester_id"])
        meta = self.DOCS.get(payload["doc_type"])
        if meta is None:
            raise RailError("RAIL-404", f"unknown doc_type {payload['doc_type']!r}")
        time.sleep(0.01)
        content = f"{payload['doc_type']}:{payload['requester_id']}:mandatezero-sandbox"
        return {
            "rail": "digilocker",
            "action": "fetch_doc",
            "status": "SUCCESS",
            "doc_id": meta["doc_id"],
            "doc_type": payload["doc_type"],
            "issued_by": meta["issued_by"],
            "content_sha256": __import__("hashlib").sha256(content.encode()).hexdigest(),
            "shared_with": payload["requester_id"],
            "fetched_ts": _now_iso(),
        }


class AARail:
    name = "aa"
    actions = ("create_consent",)

    def create_consent(self, payload: dict) -> dict:
        _require(payload, ["fi_types", "purpose"])
        time.sleep(0.006)
        return {
            "rail": "aa",
            "action": "create_consent",
            "status": "SUCCESS",
            "consent_id": "AAC-" + uuid.uuid4().hex[:12],
            "fi_types": payload["fi_types"],
            "purpose": payload["purpose"],
            "expires_at": _now_iso(),
        }


RAILS: dict[str, object] = {"upi": UPIRail(), "digilocker": DigiLockerRail(), "aa": AARail()}


def execute(rail: str, action: str, payload: dict) -> dict:
    adapter = RAILS.get(rail)
    if adapter is None:
        raise RailError("RAIL-404", f"unknown rail {rail!r}")
    if action not in adapter.actions:
        raise RailError("RAIL-404", f"rail {rail!r} does not support action {action!r}")
    return getattr(adapter, action)(payload)

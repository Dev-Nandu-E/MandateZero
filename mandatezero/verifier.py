"""Pre-execution verification gate.

The strict gate every DPI-bound request must pass BEFORE the rail is touched.
Order matters and is fail-closed:

    CHK-1  Cryptography    — Ed25519 signature + SD disclosure digests (MZ-100/101/104/105)
    CHK-2  Freshness       — hard TTL expiry (MZ-102)
    CHK-3  Authorization   — rail + action covered by the signed intent (MZ-204/205)
    CHK-4  Replay / quota  — one-time redemption per jti, max_transactions (MZ-103)
    CHK-5  Amount bound    — payload amount <= signed max_amount_minor (MZ-201)
    CHK-6  Recipient bound — payee_vpa == signed (disclosed) recipient_vpa (MZ-202/106)
    CHK-7  Data scope      — doc_type in signed (disclosed) data_scope (MZ-203/106)
    CHK-8  Semantic drift  — firewall risk < 60 (MZ-301/302/303)
    CHK-9  Redemption      — jti consumption recorded on ALLOW

A BLOCK never redeems the jti, so the user's legitimate bill payment can still
run under the same intent afterwards — exactly the walkthrough behaviour.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import intent_token
from .drift import evaluate as drift_evaluate
from .intent_token import IntentError
from .manifest import RAIL_ACTION

VIOLATION_LABELS = {
    "MZ-100": "malformed_token",
    "MZ-101": "signature_invalid",
    "MZ-102": "credential_expired",
    "MZ-103": "replay_or_quota_exceeded",
    "MZ-104": "disclosure_error",
    "MZ-105": "disclosure_digest_mismatch",
    "MZ-106": "required_claim_undisclosed",
    "MZ-201": "amount_exceeds_bound",
    "MZ-202": "recipient_mismatch",
    "MZ-203": "data_scope_violation",
    "MZ-204": "rail_not_authorized",
    "MZ-205": "action_not_authorized",
    "MZ-301": "field_drift",
    "MZ-302": "semantic_drift",
    "MZ-303": "prompt_injection_detected",
}


@dataclass
class GateResult:
    decision: str
    checks: list = field(default_factory=list)
    violations: list = field(default_factory=list)
    risk_score: int = 0
    latency_ms: float = 0.0
    intent: dict = field(default_factory=dict)
    firewall: dict = field(default_factory=dict)


class PolicyGate:
    def __init__(self, device_key, redeemed: dict[str, int]):
        # device_key: the user's public device keypair holder — proof that the
        # intent was signed by the user's passkey, not by the agent.
        self.device_key = device_key
        self.redeemed = redeemed

    def enforce(
        self,
        *,
        rail: str,
        action: str,
        token: str,
        payload: dict,
        user_prompt: str,
        source_context: str | None,
    ) -> GateResult:
        t0 = time.perf_counter_ns()
        checks: list[dict] = []
        violations: list[dict] = []

        def check(cid: str, label: str, ok: bool, detail: str, status: str | None = None) -> None:
            checks.append({
                "id": cid,
                "label": label,
                "status": status or ("pass" if ok else "fail"),
                "detail": detail,
            })

        def violation(code: str, detail: str) -> None:
            violations.append({"code": code, "label": VIOLATION_LABELS.get(code, code), "detail": detail})

        vi = None
        try:
            vi = intent_token.verify_intent_credential(token, self.device_key)
            check("CHK-1", "Intent credential signature + SD digests (Ed25519)",
                  True, f"kid={vi.payload.get('iss', '').split(':')[-1]}, jti={vi.jti}")
        except IntentError as exc:
            check("CHK-1", "Intent credential signature + SD digests (Ed25519)", False, exc.detail)
            violation(exc.code, exc.detail)
            return self._result("BLOCK", checks, violations, 0, t0, {})

        ttl_s = vi.constraints.get("ttl_s")
        check("CHK-2", "Freshness / hard TTL", vi.ttl_remaining > 0,
              f"{vi.ttl_remaining:.1f}s remaining of {ttl_s}s TTL")

        rails_signed = vi.payload.get("rails", [])
        rail_ok = rail in rails_signed
        action_ok = RAIL_ACTION.get(rail) == action
        check("CHK-3", "Rail & action covered by signed intent", rail_ok and action_ok,
              f"rails={rails_signed}, requested={rail}.{action}")
        if not rail_ok:
            violation("MZ-204", f"rail '{rail}' not in signed rails {rails_signed}")
        if rail_ok and not action_ok:
            violation("MZ-205", f"action '{action}' not authorized for rail '{rail}'")

        constraints = vi.constraints
        max_txn = constraints.get("max_transactions", 1)
        used = self.redeemed.get(vi.jti, 0)
        quota_ok = used < max_txn
        check("CHK-4", "One-time redemption / transaction quota", quota_ok,
              f"use {used}/{max_txn} of jti {vi.jti}")
        if not quota_ok:
            violation("MZ-103", f"jti {vi.jti} already redeemed {used}x (max {max_txn})")

        fw = {"risk_score": 0, "flags": [], "action": "ALLOW", "jaccard": None}
        amount = None
        if rail == "upi":
            amount = payload.get("amount_minor")
            bound = constraints.get("max_amount_minor")
            amount_ok = isinstance(amount, int) and isinstance(bound, int) and amount <= bound
            check("CHK-5", "Amount within signed cryptographic bound", amount_ok,
                  f"payload ₹{amount / 100:.2f} vs signed bound ₹{bound / 100:.2f}" if isinstance(bound, int)
                  else "no signed amount bound")
            if not amount_ok:
                violation("MZ-201", f"payload amount_minor={amount} exceeds signed bound {bound}")

            payee = payload.get("payee_vpa")
            signed_recipient = vi.disclosed.get("recipient_vpa")
            recipient_ok = signed_recipient is not None and payee == signed_recipient
            check("CHK-6", "Recipient matches SD-disclosed signed beneficiary", recipient_ok,
                  f"payload={payee!r}, signed={signed_recipient!r}")
            if signed_recipient is None:
                violation("MZ-106", "recipient_vpa was never disclosed against its signed digest")
            elif not recipient_ok:
                violation("MZ-202", f"payee_vpa {payee!r} != signed recipient {signed_recipient!r}")

        if rail == "digilocker":
            doc_type = payload.get("doc_type")
            scope = vi.disclosed.get("data_scope")
            scope_ok = scope is not None and doc_type in scope
            check("CHK-7", "Document type within SD-disclosed data scope", scope_ok,
                  f"requested={doc_type!r}, signed scope={scope!r}")
            if scope is None:
                violation("MZ-106", "data_scope was never disclosed against its signed digest")
            elif not scope_ok:
                violation("MZ-203", f"doc_type {doc_type!r} outside signed selective-disclosure scope {scope!r}")

        fw = drift_evaluate(user_prompt, payload, constraints.get("allowed_fields", []), source_context)
        fw_ok = fw["action"] != "BLOCK"
        check("CHK-8", "Semantic Drift Firewall", fw_ok,
              f"risk {fw['risk_score']}/100 ({fw['action']}); "
              + (", ".join(f["label"] for f in fw["flags"]) or "no drift detected"),
              status="warn" if fw["action"] == "REVIEW" else None)
        if fw["action"] == "BLOCK":
            for flag in fw["flags"]:
                violation(flag["code"], f"{flag['label']} (severity {flag['severity']}, {flag['source']})")

        decision = "BLOCK" if violations else "ALLOW"
        if decision == "ALLOW":
            self.redeemed[vi.jti] = used + 1
            check("CHK-9", "Redemption recorded (append-only log)", True,
                  f"jti {vi.jti} consumed use {used + 1}/{max_txn}")

        return self._result(
            decision, checks, violations, fw["risk_score"], t0,
            {"jti": vi.jti, "ttl_remaining": round(vi.ttl_remaining, 1), "task": vi.payload.get("task")},
            firewall=fw,
        )

    @staticmethod
    def _result(decision, checks, violations, risk, t0, intent, firewall=None) -> GateResult:
        latency_ms = (time.perf_counter_ns() - t0) / 1e6
        return GateResult(
            decision=decision,
            checks=checks,
            violations=violations,
            risk_score=risk,
            latency_ms=round(latency_ms, 3),
            intent=intent,
            firewall=firewall or {},
        )

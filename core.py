"""MandateZeroCore — wires keys, manifests, the verification gate, mock rails,
the zero-PII transparency log and proxy-signed receipts into one pipeline.

Flow:
    create_intent()   → structured Intent Manifest from the user's prompt
    approve_intent()   → ONE passkey/biometric tap signs the Intent Credential
                         (recipient + data scope pinned via SD-JWT disclosures)
    enforce()          → protocol-agnostic pre-execution gate; only payloads
                         that pass it ever reach a DPI rail; every outcome is
                         appended to the Merkle transparency log
"""
from __future__ import annotations

import time
import uuid
from pathlib import Path

from .agent import SimulatedAgent  # re-exported for convenience
from .canon import canonical, sha256_hex
from .drift import evaluate as drift_evaluate  # noqa: F401  (public re-export)
from .intent_token import IntentError, issue_intent_credential
from .keys import Ed25519KeyPair
from .manifest import MERCHANT_DIRECTORY, RAIL_ACTION, build_manifest
from .rails import RailError, execute as rail_execute
from .transparency import ReceiptService, TransparencyLog
from .verifier import PolicyGate, VIOLATION_LABELS


class MandateZeroCore:
    def __init__(self, data_dir: Path | None = None, sub: str = "user:demo-001"):
        self.data_dir = data_dir
        self.device_key = Ed25519KeyPair.generate("device-passkey")
        self.proxy_key = Ed25519KeyPair.generate("policy-proxy")
        persist = (data_dir / "transparency_log.jsonl") if data_dir else None
        self.log = TransparencyLog(persist)
        self.receipt_service = ReceiptService(self.proxy_key)
        self.manifests: dict[str, object] = {}
        self.tokens: dict[str, dict] = {}
        self.prompts: dict[str, str] = {}
        self.constraint_fps: dict[str, str] = {}
        self.redeemed: dict[str, int] = {}
        self.gate = PolicyGate(self.device_key, self.redeemed)
        self.agent = SimulatedAgent()
        self.sub = sub

    # ---------------------------------------------------------------- intents
    def create_intent(
        self,
        user_prompt: str,
        rails: tuple[str, ...] = ("upi", "digilocker"),
        task: str = "pay_and_share",
        overrides: dict | None = None,
    ) -> dict:
        manifest = build_manifest(user_prompt, rails=rails, task=task, overrides=overrides)
        self.manifests[manifest.manifest_id] = manifest
        return manifest.to_dict()

    def approve_intent(self, manifest_id: str, presence: str = "passkey") -> dict:
        """The single passkey/biometric tap. Signs the Intent Manifest bounds."""
        manifest = self.manifests.get(manifest_id)
        if manifest is None:
            raise KeyError(f"unknown manifest {manifest_id}")
        if presence != "passkey":
            raise PermissionError("user presence (passkey/biometric) required to sign an intent")
        if manifest.status != "PENDING_APPROVAL":
            raise ValueError(f"manifest {manifest_id} is {manifest.status}, not pending approval")

        recipient_vpa = MERCHANT_DIRECTORY.get(manifest.provider) if manifest.provider else None
        manifest.constraints["recipient_vpa"] = recipient_vpa

        sd_claims: dict = {}
        if recipient_vpa:
            sd_claims["recipient_vpa"] = recipient_vpa
        if manifest.constraints["data_scope"]:
            sd_claims["data_scope"] = manifest.constraints["data_scope"]

        now = time.time()
        ttl_s = manifest.constraints["ttl_s"]
        jti = "mz-int-" + uuid.uuid4().hex[:12]
        claims = {
            "iss": f"did:mz:device:{self.device_key.kid}",
            "sub": self.sub,
            "iat": int(now),
            "exp": int(now + ttl_s),
            "ttl_s": ttl_s,
            "jti": jti,
            "task": manifest.task,
            "rails": manifest.rails,
            "constraints": {
                k: v for k, v in manifest.constraints.items()
                if k not in ("recipient_vpa", "data_scope")
            },
        }
        token, disclosures, payload = issue_intent_credential(claims, sd_claims, self.device_key)

        manifest.status = "APPROVED"
        self.tokens[jti] = {"token": token, "disclosures": disclosures, "payload": payload}
        self.prompts[jti] = manifest.user_prompt
        self.constraint_fps[jti] = manifest.constraint_fingerprint()

        self.log.append({
            "type": "INTENT_ISSUED",
            "intent_jti": jti,
            "rail": "|".join(manifest.rails),
            "action": "signed",
            "amount_minor": None,
            "recipient_fp": None,
            "doc_type": None,
            "violation_codes": [],
            "risk_score": 0,
            "constraint_fp": self.constraint_fps[jti],
            "token_fp": sha256_hex(token.encode())[:16],
        })
        return {
            "manifest": manifest.to_dict(),
            "token": token,
            "disclosures": disclosures,
            "signed_payload": payload,
            "signed_via": f"device passkey (Ed25519, kid={self.device_key.kid})",
        }

    # ------------------------------------------------------------- enforcement
    def enforce(
        self,
        rail: str,
        action: str,
        token: str,
        payload: dict,
        context: str | None = None,
    ) -> dict:
        """Pre-execution verification gate + rail execution + audit logging."""
        result = self.gate.enforce(
            rail=rail,
            action=action,
            token=token,
            payload=payload,
            user_prompt=self.prompts.get(_peek_jti(token), ""),
            source_context=context,
        )

        rail_response = None
        receipt = None
        jti = result.intent.get("jti", "unknown")
        violation_codes = [v["code"] for v in result.violations]

        if result.decision == "ALLOW":
            try:
                rail_response = rail_execute(rail, action, payload)
            except RailError as exc:
                result.decision = "BLOCK"
                violation_codes = [exc.code]
                result.violations.append({"code": exc.code, "label": "rail_schema_error", "detail": exc.detail})
                for chk in result.checks:
                    if chk["id"] == "CHK-9":
                        chk["status"] = "fail"

        recipient_fp = None
        amount_minor = None
        doc_type = None
        if rail == "upi":
            amount_minor = payload.get("amount_minor") if isinstance(payload.get("amount_minor"), int) else None
            payee = payload.get("payee_vpa")
            recipient_fp = sha256_hex(str(payee).encode())[:16] if payee else None
        if rail == "digilocker":
            doc_type = payload.get("doc_type")

        leaf = self.log.append({
            "type": "ACTION_BLOCKED" if result.decision == "BLOCK" else "ACTION_ALLOWED",
            "intent_jti": jti,
            "rail": rail,
            "action": action,
            "amount_minor": amount_minor,
            "recipient_fp": recipient_fp,
            "doc_type": doc_type,
            "violation_codes": violation_codes,
            "risk_score": result.risk_score,
            "constraint_fp": self.constraint_fps.get(jti),
            "token_fp": sha256_hex(token.encode())[:16],
        })

        envelope = {
            "decision": result.decision,
            "request_id": "mz-req-" + uuid.uuid4().hex[:12],
            "ts": round(time.time(), 3),
            "rail": rail,
            "action": action,
            "checks": result.checks,
            "violations": [
                {**v, "label": VIOLATION_LABELS.get(v["code"], v.get("label", v["code"]))}
                for v in result.violations
            ],
            "risk_score": result.risk_score,
            "firewall": result.firewall,
            "latency_ms": result.latency_ms,
            "intent": result.intent,
            "rail_response": rail_response,
            "receipt": receipt,
            "log": {"leaf_index": leaf["index"], "leaf_hash": leaf["leaf_hash"], "root": leaf["root"]},
        }

        if result.decision == "BLOCK":
            receipt = self.receipt_service.sign_receipt({
                "decision": "BLOCKED",
                "intent_jti": jti,
                "rail": rail,
                "action": action,
                "violation_codes": violation_codes,
                "risk_score": result.risk_score,
                "leaf_index": leaf["index"],
                "leaf_hash": leaf["leaf_hash"],
                "root_sha256": leaf["root"],
            })
            envelope["receipt"] = receipt
        return envelope


def _peek_jti(token: str) -> str:
    """Best-effort unverified jti extraction, used only to bind the stored
    user prompt for drift scoring. Any tampering is caught by CHK-1 anyway."""
    import json

    from .canon import b64u_decode

    try:
        payload = json.loads(b64u_decode(token.split(".")[1]))
        return str(payload.get("jti", ""))
    except Exception:  # noqa: BLE001
        return ""

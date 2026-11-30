"""Zero-PII Transparency Log + signed receipts.

Every approved AND blocked intent becomes a hashed leaf in an append-only
RFC 6962 Merkle tree (modeled after Certificate Transparency). Leaves contain
fingerprints and hashes only — never raw VPAs, names, document text, or any
other PII — so regulators/banks can audit DPDP-Act consent compliance without
raw personal data ever leaving the sovereign boundary.

Leaf entry schema (all values ASCII, canonical JSON bytes are hashed):
    v, seq, ts, type (INTENT_ISSUED | ACTION_ALLOWED | ACTION_BLOCKED),
    intent_jti, rail, action, amount_minor, recipient_fp (SHA-256(vpa)[:16]),
    doc_type, violation_codes, risk_score, constraint_fp, token_fp

Violation receipts are signed by the proxy's Ed25519 key, making a block
attributable and tamper-evident for dispute resolution.
"""
from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

from .canon import b64u_encode, canonical
from .merkle import MerkleTree, leaf_hash, verify_inclusion

LEAF_TYPES = ("INTENT_ISSUED", "ACTION_ALLOWED", "ACTION_BLOCKED")


class TransparencyLog:
    def __init__(self, persist_path: Path | None = None):
        self.tree = MerkleTree()
        self.entries: list[dict] = []
        self.persist_path = persist_path
        if persist_path is not None and persist_path.exists():
            for line in persist_path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    rec = json.loads(line)
                    self.tree.append(rec["leaf_data"].encode("utf-8"))
                    self.entries.append(rec)

    def append(self, entry: dict) -> dict:
        rec_entry = {
            "v": 1,
            "seq": len(self.entries),
            "ts": round(time.time(), 3),
            **entry,
        }
        data = canonical(rec_entry)
        index = self.tree.append(data)
        rec = {
            "index": index,
            "leaf_hash": leaf_hash(data).hex(),
            "root": self.tree.root().hex(),
            "entry": rec_entry,
            "leaf_data": data.decode("utf-8"),
        }
        self.entries.append(rec)
        if self.persist_path is not None:
            with self.persist_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    def sth(self) -> dict:
        return {
            "tree_size": len(self.tree),
            "root_sha256": self.tree.root().hex(),
            "generated_ts": round(time.time(), 3),
        }

    def inclusion_proof(self, index: int) -> dict:
        rec = self.entries[index]
        return {
            "index": index,
            "tree_size": len(self.tree),
            "leaf_hash": rec["leaf_hash"],
            "root_sha256": self.tree.root().hex(),
            "path": self.tree.inclusion_path(index),
        }

    def verify_leaf(self, index: int) -> bool:
        rec = self.entries[index]
        return verify_inclusion(
            rec["leaf_hash"], index, len(self.tree), self.tree.inclusion_path(index), self.tree.root().hex()
        )


class ReceiptService:
    """Proxy-signed violation receipts (Ed25519 over canonical receipt body)."""

    def __init__(self, proxy_key):
        self.proxy_key = proxy_key
        self.receipts: list[dict] = []

    def sign_receipt(self, body: dict) -> dict:
        receipt = {
            "receipt_id": "mz-rcp-" + uuid.uuid4().hex[:12],
            "issued_ts": round(time.time(), 3),
            "proxy_kid": self.proxy_key.kid,
            **body,
        }
        signature = self.proxy_key.sign(canonical(receipt))
        receipt["signature"] = b64u_encode(signature)
        self.receipts.append(receipt)
        return receipt

    def verify_receipt(self, receipt: dict) -> bool:
        import base64

        body = {k: v for k, v in receipt.items() if k != "signature"}
        signature = receipt.get("signature", "")
        padded = signature + "=" * (-len(signature) % 4)
        return self.proxy_key.verify(base64.urlsafe_b64decode(padded), canonical(body))

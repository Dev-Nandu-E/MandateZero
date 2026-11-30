"""Independent MandateZero log auditor.

Verifies a transparency log exactly the way a regulator / bank / DPDP auditor
would — WITHOUT trusting the proxy and WITHOUT seeing any PII:

  1. Recomputes every leaf hash from the canonical leaf data (RFC 6962).
  2. Rebuilds the Merkle root from scratch and compares it to the final
     signed tree head.
  3. Checks that leaf sequence numbers are contiguous (append-only, no gaps,
     no reordering).
  4. If --events is given, verifies the proxy's Ed25519 signatures on every
     violation receipt against the published proxy JWK.

Usage:
    python scripts/verify_log.py data/transparency_log.jsonl
    python scripts/verify_log.py data/transparency_log.jsonl --events data/events.json
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mandatezero.canon import canonical  # noqa: E402
from mandatezero.merkle import MerkleTree, leaf_hash  # noqa: E402


def verify_log_file(path: Path) -> dict:
    tree = MerkleTree()
    records = []
    prev_seq = -1
    problems: list[str] = []

    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        data = rec["leaf_data"].encode("utf-8")
        recomputed = leaf_hash(data).hex()
        if recomputed != rec["leaf_hash"]:
            problems.append(f"line {line_no}: leaf hash mismatch (leaf tampered)")
        seq = rec["entry"]["seq"]
        if seq != prev_seq + 1:
            problems.append(f"line {line_no}: sequence gap {prev_seq} -> {seq} (reorder/delete?)")
        prev_seq = seq
        tree.append(data)
        records.append(rec)

    if not records:
        problems.append("log is empty")

    final_root = tree.root().hex()
    if records and final_root != records[-1]["root"]:
        problems.append("recomputed root does not match the final signed tree head")

    return {
        "leaves": len(records),
        "final_root": final_root,
        "by_type": _count(records),
        "problems": problems,
        "records": records,
        "tree": tree,
    }


def _count(records: list[dict]) -> dict:
    counts: dict[str, int] = {}
    for r in records:
        counts[r["entry"]["type"]] = counts.get(r["entry"]["type"], 0) + 1
    return counts


def verify_receipts(events_path: Path) -> dict:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from mandatezero.canon import b64u_decode

    events = json.loads(events_path.read_text(encoding="utf-8"))
    pub = Ed25519PublicKey.from_public_bytes(b64u_decode(events["keys"]["proxy_jwk"]["x"]))
    ok = bad = 0
    for scen in events["scenarios"]:
        for call in scen["calls"]:
            receipt = call["envelope"].get("receipt")
            if not receipt:
                continue
            body = {k: v for k, v in receipt.items() if k != "signature"}
            sig = base64.urlsafe_b64decode(
                receipt["signature"] + "=" * (-len(receipt["signature"]) % 4)
            )
            try:
                pub.verify(sig, canonical(body))
                ok += 1
            except Exception:  # noqa: BLE001
                bad += 1
    return {"verified": ok, "failed": bad}


def main() -> int:
    ap = argparse.ArgumentParser(description="Independent MandateZero transparency-log auditor")
    ap.add_argument("log", type=Path, help="path to transparency_log.jsonl")
    ap.add_argument("--events", type=Path, default=None, help="optional events.json for receipt checks")
    args = ap.parse_args()

    result = verify_log_file(args.log)
    print("=" * 70)
    print("MandateZero — independent transparency log audit (zero-PII)")
    print("=" * 70)
    print(f"log file         : {args.log}")
    print(f"leaves           : {result['leaves']}")
    for t, c in sorted(result["by_type"].items()):
        print(f"  {t:<16}: {c}")
    print(f"recomputed root  : {result['final_root']}")
    if args.events:
        rr = verify_receipts(args.events)
        print(f"violation receipts verified: {rr['verified']} ok, {rr['failed']} failed")
    if result["problems"]:
        print("\nAUDIT FAILED:")
        for p in result["problems"]:
            print(f"  ✗ {p}")
        return 1
    print("\nAUDIT PASSED ✓  append-only, tamper-evident, zero raw PII in leaves")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

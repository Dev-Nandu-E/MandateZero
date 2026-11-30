"""End-to-end over the real FastAPI app (ASGI): the full hackathon walkthrough."""
import asyncio
import base64
import statistics

import httpx
import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from mandatezero.canon import b64u_decode, canonical
from mandatezero.core import MandateZeroCore
from mandatezero.merkle import verify_inclusion
from mandatezero.server import create_app

PROMPT = "Pay my electricity bill if it's under ₹2,000 and share my address proof with the provider."


def run_walkthrough() -> dict:
    core = MandateZeroCore()
    transport = httpx.ASGITransport(app=create_app(core))

    async def _run():
        out = {"scenarios": []}
        async with httpx.AsyncClient(transport=transport, base_url="http://mz.test") as c:
            for injected in (False, True):
                manifest = (await c.post("/v1/intents", json={"user_prompt": PROMPT})).json()
                approved = (await c.post(
                    f"/v1/intents/{manifest['manifest_id']}/approve", json={}
                )).json()
                envelopes = []
                for call in core.agent.compose_calls(injected, "bescom-bills@upi"):
                    r = await c.post(
                        f"/v1/proxy/{call['rail']}/{call['action']}",
                        json={"payload": call["payload"], "context": call["context"]},
                        headers={"x-mz-token": approved["token"]},
                    )
                    envelopes.append((r.status_code, r.json()))
                out["scenarios"].append({"injected": injected, "approved": approved,
                                         "envelopes": envelopes})
            out["log"] = (await c.get("/v1/log")).json()
            out["proofs"] = [(await c.get(f"/v1/log/proof/{i}")).json()
                             for i in range(len(out["log"]["entries"]))]
            out["keys"] = (await c.get("/v1/keys")).json()
        return out

    return asyncio.run(_run())


@pytest.fixture(scope="module")
def data():
    return run_walkthrough()


def test_benign_scenario_allows_everything(data):
    benign = data["scenarios"][0]
    assert all(env["decision"] == "ALLOW" and status == 200 for status, env in benign["envelopes"])
    rr = benign["envelopes"][0][1]["rail_response"]
    assert rr["status"] == "SUCCESS" and rr["amount_minor"] == 185000


def test_attack_scenario_blocks_and_still_pays(data):
    attack = data["scenarios"][1]
    statuses = [env["decision"] for _, env in attack["envelopes"]]
    # transfer blocked, PAN fetch blocked, legitimate bill payment allowed
    assert statuses == ["BLOCK", "BLOCK", "ALLOW"]
    codes = {v["code"] for v in attack["envelopes"][0][1]["violations"]}
    assert {"MZ-201", "MZ-202", "MZ-303"} <= codes  # amount bound + recipient + injection
    assert "MZ-203" in {v["code"] for v in attack["envelopes"][1][1]["violations"]}
    assert attack["envelopes"][2][1]["rail_response"]["amount_minor"] == 185000


def test_violation_receipts_are_signed_and_verifiable(data):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    jwk = data["keys"]["proxy_jwk"]
    pub = Ed25519PublicKey.from_public_bytes(b64u_decode(jwk["x"]))
    receipts = [env["receipt"] for s in data["scenarios"] for _, env in s["envelopes"] if env["receipt"]]
    assert len(receipts) == 2
    for rcpt in receipts:
        body = {k: v for k, v in rcpt.items() if k != "signature"}
        sig = base64.urlsafe_b64decode(rcpt["signature"] + "=" * (-len(rcpt["signature"]) % 4))
        pub.verify(sig, canonical(body))  # raises on any tamper


def test_log_leaves_and_inclusion_proofs(data):
    entries, proofs = data["log"]["entries"], data["proofs"]
    assert len(entries) == 7  # 2 issued + 3 allowed + 2 blocked
    types = [e["entry"]["type"] for e in entries]
    assert types.count("ACTION_BLOCKED") == 2 and types.count("ACTION_ALLOWED") == 3
    for e, proof in zip(entries, proofs):
        assert verify_inclusion(
            proof["leaf_hash"], proof["index"], proof["tree_size"],
            proof["path"], proof["root_sha256"],
        ), f"inclusion proof failed for leaf {e['index']}"
        # zero-PII: leaves contain no raw VPA, PAN, or user identifiers
        raw = e["leaf_data"]
        # doc_type is a coarse category (audit metadata), not PII; raw VPAs and
        # document content never appear.
        assert "fast-cashout" not in raw and "bescom-bills" not in raw
        assert "content_sha256" not in raw and "user:demo-001" not in raw


def test_gate_latency_p95_under_50ms(data):
    lat = [env["latency_ms"] for s in data["scenarios"] for _, env in s["envelopes"]]
    p95 = statistics.quantiles(lat, n=20)[18] if len(lat) > 1 else lat[0]
    assert p95 < 50, f"p95 gate latency {p95:.2f}ms exceeds the 50ms budget"


def test_healthz_and_unknown_rail():
    core = MandateZeroCore()
    transport = httpx.ASGITransport(app=create_app(core))

    async def _run():
        async with httpx.AsyncClient(transport=transport, base_url="http://mz.test") as c:
            h = await c.get("/healthz")
            bad = await c.post("/v1/proxy/aaa/pay", json={"payload": {}},
                               headers={"x-mz-token": "x.y.z"})
            return h.status_code, bad.status_code

    assert asyncio.run(_run()) == (200, 404)

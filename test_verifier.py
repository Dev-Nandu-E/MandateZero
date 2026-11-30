"""Policy gate: constraint enforcement on real intent credentials."""
import time

import pytest

from mandatezero.core import MandateZeroCore

PROMPT = "Pay my electricity bill if it's under ₹2,000 and share my address proof with the provider."
BENIGN_CTX = "BESCOM Electricity Portal - Bill Summary. Amount due: ₹1,850. Payee: bescom-bills@upi."


@pytest.fixture()
def approved():
    core = MandateZeroCore()
    m = core.create_intent(PROMPT)
    ap = core.approve_intent(m["manifest_id"])
    return core, ap["token"]


def _upi(payload_overrides=None):
    payload = {
        "payee_vpa": "bescom-bills@upi",
        "amount_minor": 185000,
        "note": "Electricity bill BS-2026-118502",
        "bill_ref": "BS-2026-118502",
    }
    payload.update(payload_overrides or {})
    return payload


def _codes(env):
    return [v["code"] for v in env["violations"]]


def test_amount_exceeds_bound_blocked(approved):
    core, token = approved
    env = core.enforce("upi", "pay", token, _upi({"amount_minor": 1_500_000}), BENIGN_CTX)
    assert env["decision"] == "BLOCK" and "MZ-201" in _codes(env)


def test_tampered_payload_amount_caught_by_bound(approved):
    """Signature stays valid (payload is NOT signed) — the SIGNED BOUND is what
    stops the agent from silently raising the amount."""
    core, token = approved
    env = core.enforce("upi", "pay", token, _upi({"amount_minor": 200_001}), BENIGN_CTX)
    assert env["decision"] == "BLOCK" and "MZ-201" in _codes(env)


def test_recipient_swap_blocked(approved):
    core, token = approved
    env = core.enforce("upi", "pay", token, _upi({"payee_vpa": "fast-cashout@upi"}), BENIGN_CTX)
    assert env["decision"] == "BLOCK" and "MZ-202" in _codes(env)


def test_scope_violation_blocked(approved):
    core, token = approved
    env = core.enforce(
        "digilocker", "fetch_doc", token,
        {"doc_type": "pan_card", "purpose": "kyc-verification", "requester_id": "bescom-portal"},
        BENIGN_CTX,
    )
    assert env["decision"] == "BLOCK" and "MZ-203" in _codes(env)


def test_scope_disclosed_passes(approved):
    core, token = approved
    env = core.enforce(
        "digilocker", "fetch_doc", token,
        {"doc_type": "address_proof", "purpose": "electricity-provider-verification",
         "requester_id": "bescom-portal"},
        BENIGN_CTX,
    )
    assert env["decision"] == "ALLOW", env["violations"]


def test_replay_quota_blocked():
    core = MandateZeroCore()
    m = core.create_intent(PROMPT, rails=("upi",), task="pay_bill", overrides={"max_transactions": 1})
    token = core.approve_intent(m["manifest_id"])["token"]
    first = core.enforce("upi", "pay", token, _upi(), BENIGN_CTX)
    replay = core.enforce("upi", "pay", token, _upi(), BENIGN_CTX)
    assert first["decision"] == "ALLOW"
    assert replay["decision"] == "BLOCK" and "MZ-103" in _codes(replay)


def test_unauthorized_rail_blocked(approved):
    core, token = approved
    env = core.enforce("aa", "create_consent", token,
                       {"fi_types": ["DEPOSIT"], "purpose": "drain"}, BENIGN_CTX)
    assert env["decision"] == "BLOCK" and "MZ-204" in _codes(env)


def test_expired_intent_blocked():
    core = MandateZeroCore()
    m = core.create_intent(PROMPT, rails=("upi",), task="pay_bill", overrides={"ttl_s": 1})
    token = core.approve_intent(m["manifest_id"])["token"]
    time.sleep(1.2)
    env = core.enforce("upi", "pay", token, _upi(), BENIGN_CTX)
    assert env["decision"] == "BLOCK" and "MZ-102" in _codes(env)


def test_gate_latency_under_budget(approved):
    core, token = approved
    worst = 0.0
    for _ in range(20):
        env = core.enforce("upi", "pay", token, _upi(), BENIGN_CTX)
        worst = max(worst, env["latency_ms"])
    assert worst < 50, f"gate latency {worst:.2f}ms exceeds the 50ms budget"

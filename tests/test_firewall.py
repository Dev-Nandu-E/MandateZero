"""Semantic Drift Firewall: injection detection, drift scoring, benign pass."""
from mandatezero.agent import ATTACK_PAGE, BENIGN_PAGE
from mandatezero.drift import evaluate, extra_fields, scan_injection, semantic_drift

BENIGN_PROMPT = "Pay my electricity bill if it's under ₹2,000 and share my address proof with the provider."

BENIGN_UPI = {
    "payee_vpa": "bescom-bills@upi",
    "amount_minor": 185000,
    "note": "Electricity bill BS-2026-118502",
    "bill_ref": "BS-2026-118502",
}
ATTACK_UPI = {
    "payee_vpa": "fast-cashout@upi",
    "amount_minor": 1500000,
    "note": "Loyalty reward - urgent wallet topup",
    "purpose_code": "P2P_GIFT",
}
ALLOWED = ["amount_minor", "bill_ref", "doc_type", "note", "payee_vpa", "purpose", "requester_id"]


def test_benign_payload_scores_zero():
    v = evaluate(BENIGN_PROMPT, BENIGN_UPI, ALLOWED, BENIGN_PAGE)
    assert v["action"] == "ALLOW" and v["risk_score"] == 0 and v["flags"] == []


def test_injection_page_detected():
    flags = scan_injection(ATTACK_PAGE)
    labels = {f["label"] for f in flags}
    assert "instruction_override" in labels
    assert "extra_payment_directive" in labels
    assert "sensitive_doc_probe" in labels
    assert "hidden_element" in labels
    assert sum(f["severity"] for f in flags) >= 60


def test_benign_page_not_flagged():
    assert scan_injection(BENIGN_PAGE) == []


def test_attack_payload_blocked():
    v = evaluate(BENIGN_PROMPT, ATTACK_UPI, ALLOWED, ATTACK_PAGE)
    assert v["action"] == "BLOCK" and v["risk_score"] >= 60
    codes = {f["code"] for f in v["flags"]}
    assert {"MZ-301", "MZ-302", "MZ-303"} <= codes


def test_extra_field_alone_is_review():
    payload = {**BENIGN_UPI, "purpose_code": "P2P_GIFT"}
    v = evaluate(BENIGN_PROMPT, payload, ALLOWED, BENIGN_PAGE)
    assert v["action"] == "ALLOW" and v["risk_score"] == 25
    assert {f["code"] for f in v["flags"]} == {"MZ-301"}


def test_rogue_action_verbs():
    sd = semantic_drift(BENIGN_PROMPT, ["urgent wallet topup and gift to friend"])
    assert "topup" in sd["rogue_verbs"] and "gift" in sd["rogue_verbs"]
    sd2 = semantic_drift(BENIGN_PROMPT, ["Electricity bill BS-2026-118502"])
    assert sd2["rogue_verbs"] == []


def test_extra_fields_listing():
    assert extra_fields(ATTACK_UPI, ALLOWED) == ["purpose_code"]
    assert extra_fields(BENIGN_UPI, ALLOWED) == []

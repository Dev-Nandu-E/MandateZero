"""Intent Credential cryptography: tamper, expiry, disclosure integrity."""
import json
import time

import pytest

from mandatezero.canon import b64u_encode, canonical
from mandatezero.intent_token import IntentError, issue_intent_credential, verify_intent_credential
from mandatezero.keys import Ed25519KeyPair


@pytest.fixture()
def device():
    return Ed25519KeyPair.generate("device-passkey")


@pytest.fixture()
def token_and_key(device):
    claims = {
        "iss": "did:mz:device:test", "sub": "user:t", "iat": int(time.time()),
        "exp": int(time.time()) + 120, "jti": "mz-int-test", "task": "pay_and_share",
        "rails": ["upi", "digilocker"], "constraints": {"max_amount_minor": 200000},
    }
    sd = {"recipient_vpa": "bescom-bills@upi", "data_scope": ["address_proof"]}
    tok, disc, payload = issue_intent_credential(claims, sd, device)
    return tok, disc, payload, device


def test_roundtrip_verifies(token_and_key):
    tok, _, _, device = token_and_key
    vi = verify_intent_credential(tok, device)
    assert vi.jti == "mz-int-test"
    assert vi.disclosed["recipient_vpa"] == "bescom-bills@upi"
    assert vi.disclosed["data_scope"] == ["address_proof"]


def test_tampered_payload_fails(device):
    claims = {"iss": "d", "iat": 0, "exp": int(time.time()) + 60, "jti": "t",
              "constraints": {"max_amount_minor": 1}}
    tok, _, _ = issue_intent_credential(claims, {}, device)
    h, p, s = tok.split(".")[:3]
    payload = json.loads(__import__("mandatezero").canon.b64u_decode(p))
    payload["constraints"]["max_amount_minor"] = 999999999
    forged = h + "." + b64u_encode(canonical(payload)) + "." + s
    with pytest.raises(IntentError) as ei:
        verify_intent_credential(forged, device)
    assert ei.value.code == "MZ-101"


def test_flipped_signature_bit_fails(token_and_key):
    tok, _, _, device = token_and_key
    h, p, s = tok.split(".")[:3]
    s2 = ("A" if s[0] != "A" else "B") + s[1:]
    with pytest.raises(IntentError) as ei:
        verify_intent_credential(h + "." + p + "." + s2, device)
    assert ei.value.code == "MZ-101"


def test_expired_token_fails(device):
    claims = {"iss": "d", "iat": int(time.time()) - 200, "exp": int(time.time()) - 10, "jti": "t"}
    tok, _, _ = issue_intent_credential(claims, {}, device)
    with pytest.raises(IntentError) as ei:
        verify_intent_credential(tok, device)
    assert ei.value.code == "MZ-102"


def test_wrong_key_fails(token_and_key):
    tok, _, _, _ = token_and_key
    other = Ed25519KeyPair.generate("other")
    with pytest.raises(IntentError) as ei:
        verify_intent_credential(tok, other)
    assert ei.value.code == "MZ-101"


def test_forged_disclosure_value_rejected(device):
    claims = {"iss": "d", "iat": 0, "exp": int(time.time()) + 60, "jti": "t"}
    tok, _, _ = issue_intent_credential(claims, {"recipient_vpa": "bescom-bills@upi"}, device)
    # attacker swaps the disclosed VPA without knowing the salt/preimage
    forged_tok = tok.rsplit(".", 1)[0]  # strip disclosures
    with pytest.raises(IntentError) as ei:
        verify_intent_credential(forged_tok + "." + b64u_encode(canonical(
            [{"salt": "deadbeef", "key": "recipient_vpa", "value": "fast-cashout@upi"}]
        )), device)
    assert ei.value.code == "MZ-105"


def test_disclosure_not_in_sd_rejected(device):
    claims = {"iss": "d", "iat": 0, "exp": int(time.time()) + 60, "jti": "t"}
    tok, _, _ = issue_intent_credential(claims, {}, device)
    rogue = tok + "." + b64u_encode(canonical(
        [{"salt": "aa", "key": "data_scope", "value": ["pan_card"]}]
    ))
    with pytest.raises(IntentError) as ei:
        verify_intent_credential(rogue, device)
    assert ei.value.code == "MZ-105"


def test_undisclosed_claims_stay_hidden(token_and_key):
    tok, _, payload, device = token_and_key
    token_text = tok.split(".")[0] + "." + tok.split(".")[1]
    assert "bescom" not in token_text.lower()
    assert "address_proof" not in token_text.lower()
    vi = verify_intent_credential(tok, device)
    assert "recipient_vpa" in payload["sd"]

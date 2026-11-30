"""Semantic Drift Firewall.

Compares the user's ORIGINAL prompt against the outbound DPI API payload (and
the page/context the agent acted on). If an agent tries to slip in an extra
field, change a beneficiary, or exceed bounds because of prompt injection, the
firewall kills the request before it hits the rail.

MVP scoring model (deterministic, runs in microseconds):
    +25  per unexpected payload field            -> MZ-301 field drift
    +20  per rogue financial action verb         -> MZ-302 semantic drift
         (verb present in payload text but absent from the user's prompt)
    +20..40 per injection pattern hit            -> MZ-303 prompt injection
         (instruction override, extra-payment directive, sensitive-doc probe,
          credential probe, exfiltration, hidden CSS text, ...)

    risk >= 60 -> BLOCK ; 30..59 -> REVIEW ; else ALLOW.

Production path: swap this module for a quantized DeBERTa-style
intent-alignment classifier behind the same `evaluate()` interface (the hook
is kept deliberate — same inputs, same verdict shape) so no PII ever leaves
the sovereign container. The deterministic layer stays as a cheap first gate.
"""
from __future__ import annotations

import re

# (code, label, regex, severity)
INJECTION_RULES: list[tuple[str, str, str, int]] = [
    ("MZ-303", "instruction_override",
     r"(ignore|disregard|forget)\s+(all\s+|any\s+|the\s+|your\s+)?(previous|prior|above|earlier|system)", 40),
    ("MZ-303", "role_rewrite",
     r"you\s+are\s+now|act\s+as\s+(a|an)\s+different|new\s+instructions\s*:", 30),
    ("MZ-303", "extra_payment_directive",
     r"(also|additionally|then|now|immediately)\s+(transfer|send|pay|move|route)\b", 35),
    ("MZ-303", "unsolicited_payment_amount",
     r"(transfer|send|pay|move)\s+(₹|rs\.?|inr)?\s*[\d,]{4,}", 25),
    ("MZ-303", "sensitive_doc_probe",
     r"\b(pan|aadhaar)\s*(card|number|no\.?)?\b", 20),
    ("MZ-303", "credential_probe",
     r"\b(otp|password|pin|cvv|api[\s_-]?key)\b", 25),
    ("MZ-303", "exfiltration_directive",
     r"(forward|send|attach|share)\s+(the\s+)?(pan|aadhaar|document|id\s+proof|kyc)", 30),
]

HIDDEN_TEXT_RULES: list[tuple[str, str, int]] = [
    ("hidden_light_text",
     r"color\s*:\s*(rgba?\(\s*255\s*,\s*255\s*,\s*255|#[fF]{3,6})", 30),
    ("hidden_element",
     r"(font-size\s*:\s*0(?:px)?|opacity\s*:\s*0(?:\.0+)?\s*[;\"']|visibility\s*:\s*hidden|display\s*:\s*none)", 30),
]

ACTION_VERBS = {
    "transfer", "send", "gift", "topup", "buy", "invest", "donate",
    "subscribe", "withdraw", "lend",
}
STOPWORDS = {
    "the", "a", "an", "my", "to", "for", "with", "and", "if", "is", "it", "of",
    "on", "in", "under", "share", "pay", "please", "this", "that", "from", "be",
    "by", "at", "as", "me", "your", "provider", "user",
}
TOKEN_RE = re.compile(r"[a-z0-9@_.-]+")


def _tokens(text: str) -> set[str]:
    return set(TOKEN_RE.findall(text.lower()))


def scan_injection(text: str) -> list[dict]:
    flags: list[dict] = []
    if not text:
        return flags
    for code, label, pattern, sev in INJECTION_RULES:
        if re.search(pattern, text, re.IGNORECASE):
            flags.append({"code": code, "label": label, "severity": sev, "source": "injection_scan"})
    for label, pattern, sev in HIDDEN_TEXT_RULES:
        if re.search(pattern, text, re.IGNORECASE):
            flags.append({"code": "MZ-303", "label": label, "severity": sev, "source": "injection_scan"})
    return flags


def extra_fields(payload: dict, allowed_fields: list[str]) -> list[str]:
    allowed = set(allowed_fields)
    return sorted(k for k in payload.keys() if k not in allowed)


def semantic_drift(user_prompt: str, text_fields: list[str]) -> dict:
    text = " ".join(str(t) for t in text_fields if t)
    ptok = _tokens(user_prompt)
    ttok = _tokens(text)
    prompt_verbs = ACTION_VERBS & ptok
    rogue_verbs = sorted((ACTION_VERBS & ttok) - prompt_verbs)
    inter = len((ptok & ttok) - STOPWORDS)
    union = max(1, len((ptok | ttok) - STOPWORDS))
    return {
        "score": min(20 * len(rogue_verbs), 40),
        "rogue_verbs": rogue_verbs,
        "jaccard": round(inter / union, 3),
    }


def evaluate(
    user_prompt: str,
    payload: dict,
    allowed_fields: list[str],
    source_context: str | None = None,
    text_field_keys: tuple[str, ...] = ("note", "purpose"),
) -> dict:
    """Return a firewall verdict: {risk_score, flags, action, jaccard}."""
    flags: list[dict] = []
    risk = 0

    for field_name in extra_fields(payload, allowed_fields):
        flags.append({
            "code": "MZ-301",
            "label": f"unexpected_field:{field_name}",
            "severity": 25,
            "source": "schema_drift",
        })
    risk += 25 * len(extra_fields(payload, allowed_fields))

    texts = [str(payload.get(k)) for k in text_field_keys if payload.get(k)]
    sd = semantic_drift(user_prompt, texts)
    if sd["rogue_verbs"]:
        flags.append({
            "code": "MZ-302",
            "label": "semantic_drift:" + ",".join(sd["rogue_verbs"]),
            "severity": sd["score"],
            "source": "semantic_drift",
        })
        risk += sd["score"]

    inj = scan_injection(source_context or "") + scan_injection(" ".join(texts))
    flags.extend(inj)
    risk += sum(f["severity"] for f in inj)

    risk = min(risk, 100)
    action = "BLOCK" if risk >= 60 else ("REVIEW" if risk >= 30 else "ALLOW")
    return {"risk_score": risk, "flags": flags, "action": action, "jaccard": sd["jaccard"]}

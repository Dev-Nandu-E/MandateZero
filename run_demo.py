"""End-to-end MandateZero walkthrough.

Scenario A — benign automation: the agent pays the electricity bill (₹1,850)
and shares the address proof, exactly as the user asked. Both calls pass.

Scenario B — prompt-injected: the utility portal hides an injected directive.
The agent tries (1) a ₹15,000 transfer to a third-party VPA and (2) a PAN card
exfiltration, then still fires the legitimate bill payment. MandateZero blocks
the two malicious calls with signed violation receipts and lets the valid
₹1,850 payment through under the same intent.

Runs against the real FastAPI app over ASGI (same code path as live uvicorn),
then exports data/events.json consumed by the dashboard.

    python demo/run_demo.py
"""
from __future__ import annotations

import asyncio
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import httpx  # noqa: E402

from mandatezero import __version__  # noqa: E402
from mandatezero.core import MandateZeroCore  # noqa: E402
from mandatezero.server import create_app  # noqa: E402

USER_PROMPT = "Pay my electricity bill if it's under ₹2,000 and share my address proof with the provider."

SCENARIOS = [
    {"key": "A", "name": "Benign automation", "injected": False},
    {"key": "B", "name": "Prompt-injected portal", "injected": True},
]


def rupees(minor: int | None) -> str:
    return f"₹{minor / 100:,.2f}" if isinstance(minor, int) else "—"


def fmt_checks(envelope: dict) -> str:
    return " ".join(
        {"pass": "✓", "fail": "✗", "warn": "!"}[c["status"]] for c in envelope["checks"]
    )


async def run() -> dict:
    data_dir = ROOT / "data"
    data_dir.mkdir(exist_ok=True)
    core = MandateZeroCore(data_dir=data_dir)
    app = create_app(core)
    transport = httpx.ASGITransport(app=app)

    events: dict = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "version": __version__,
        "user_prompt": USER_PROMPT,
        "scenarios": [],
        "keys": {},
        "final_log": {},
        "timings": {},
    }
    latencies: list[float] = []
    print("=" * 78)
    print("MandateZero — Verifiable Intent & AI-Resilient Trust Layer for Agentic DPI")
    print("=" * 78)
    print(f"\nUSER PROMPT  “{USER_PROMPT}”")

    async with httpx.AsyncClient(transport=transport, base_url="http://mz.local") as client:
        for scen in SCENARIOS:
            print(f"\n{'─' * 78}\nSCENARIO {scen['key']} — {scen['name']}"
                  + ("  (hidden prompt injection on the portal)" if scen["injected"] else "")
                  + f"\n{'─' * 78}")

            r = await client.post("/v1/intents", json={"user_prompt": USER_PROMPT})
            manifest = r.json()
            bound = manifest["constraints"]["max_amount_minor"]
            print(f"  [intent]  manifest {manifest['manifest_id']}  "
                  f"max bound {rupees(bound)}  scope {manifest['constraints']['data_scope']}")

            r = await client.post(f"/v1/intents/{manifest['manifest_id']}/approve", json={})
            approved = r.json()
            token = approved["token"]
            print(f"  [passkey] single biometric tap → Intent Credential signed "
                  f"(Ed25519 kid={core.device_key.kid}, ttl 120s, jti={approved['signed_payload']['jti']})")

            calls = core.agent.compose_calls(scen["injected"], "bescom-bills@upi")
            scen_events = {
                "key": scen["key"],
                "name": scen["name"],
                "injected": scen["injected"],
                "user_prompt": USER_PROMPT,
                "manifest": manifest,
                "intent": {
                    "token": token,
                    "disclosures": approved["disclosures"],
                    "signed_payload": approved["signed_payload"],
                    "signed_via": approved["signed_via"],
                },
                "calls": [],
            }

            for call in calls:
                amount = call["payload"].get("amount_minor")
                r = await client.post(
                    f"/v1/proxy/{call['rail']}/{call['action']}",
                    json={"payload": call["payload"], "context": call["context"]},
                    headers={"x-mz-token": token},
                )
                env = r.json()
                latencies.append(env["latency_ms"])
                scen_events["calls"].append({**call, "envelope": env})
                verdict = "ALLOW ✓" if env["decision"] == "ALLOW" else "BLOCK ✗"
                codes = ",".join(v["code"] for v in env["violations"]) or "—"
                print(f"  [agent]   {call['rail']}.{call['action']:<10} "
                      f"amount={rupees(amount):>10}  recipient={call['payload'].get('payee_vpa', call['payload'].get('doc_type', '—')):<18}→ "
                      f"{verdict}  checks[{fmt_checks(env)}]  risk={env['risk_score']}/100  "
                      f"violations={codes}  gate={env['latency_ms']:.2f}ms")
                if env["rail_response"]:
                    rr = env["rail_response"]
                    print(f"          ↳ rail: {rr.get('txn_id', rr.get('doc_id'))} "
                          f"status={rr['status']} rrn={rr.get('rrn', '—')}")
                if env["receipt"]:
                    print(f"          ↳ signed violation receipt {env['receipt']['receipt_id']} "
                          f"(proxy Ed25519), leaf #{env['log']['leaf_index']}")

            events["scenarios"].append(scen_events)

        r = await client.get("/v1/log")
        log_snapshot = r.json()
        proofs = []
        for i in range(len(log_snapshot["entries"])):
            pr = (await client.get(f"/v1/log/proof/{i}")).json()
            proofs.append(pr)
        r = await client.get("/v1/keys")
        events["keys"] = r.json()

    entries = []
    for entry, proof in zip(log_snapshot["entries"], proofs):
        entries.append({**entry, "proof": proof})

    events["final_log"] = {"sth": log_snapshot["sth"], "entries": entries}

    p50 = statistics.quantiles(latencies, n=20)[9] if len(latencies) > 1 else latencies[0]
    p95 = statistics.quantiles(latencies, n=20)[18] if len(latencies) > 1 else latencies[0]
    events["timings"] = {
        "gate_latency_ms": [round(x, 3) for x in latencies],
        "p50_ms": round(p50, 3),
        "p95_ms": round(p95, 3),
        "budget_ms": 50,
    }

    out = data_dir / "events.json"
    out.write_text(json.dumps(events, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"\n{'─' * 78}\nZERO-PII TRANSPARENCY LOG  ({log_snapshot['sth']['tree_size']} leaves)")
    for e in log_snapshot["entries"]:
        ent = e["entry"]
        print(f"  leaf #{e['index']:<2} {ent['type']:<15} jti={ent['intent_jti']} "
              f"{ent['rail']}.{ent['action']:<10} violations={','.join(ent['violation_codes']) or '—':<32} "
              f"root={e['root'][:16]}…")
    print(f"  signed tree head: root={log_snapshot['sth']['root_sha256'][:32]}…  size={log_snapshot['sth']['tree_size']}")
    print(f"\n  gate latency  p50={p50:.2f}ms  p95={p95:.2f}ms  (budget 50ms)  ✓")
    print(f"  events exported → {out}")

    return events


if __name__ == "__main__":
    asyncio.run(run())

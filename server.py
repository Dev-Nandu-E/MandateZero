"""FastAPI application — the protocol-agnostic policy proxy.

Routes:
    POST /v1/intents                     parse user prompt → Intent Manifest
    POST /v1/intents/{id}/approve        passkey tap → signed Intent Credential
    POST /v1/proxy/{rail}/{action}       THE GATE: verify, enforce, forward
    GET  /v1/log                         transparency log + signed tree head
    GET  /v1/log/proof/{index}           RFC 6962 inclusion proof
    GET  /v1/receipts                    proxy-signed violation receipts
    GET  /v1/keys                        public JWKs (device + proxy)
    GET  /healthz

Run live:  uvicorn mandatezero.server:app --port 8787
"""
from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

if __package__ in (None, ""):  # allow `python mandatezero/server.py` for smoke tests
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mandatezero import __version__
from mandatezero.core import MandateZeroCore


class IntentRequest(BaseModel):
    user_prompt: str
    rails: list[str] = Field(default=["upi", "digilocker"])
    task: str = "pay_and_share"


class ApproveRequest(BaseModel):
    presence: str = "passkey"


class ProxyRequest(BaseModel):
    payload: dict
    context: str | None = None


def create_app(core: MandateZeroCore | None = None) -> FastAPI:
    core = core or MandateZeroCore()
    app = FastAPI(
        title="MandateZero Policy Proxy",
        description="Verifiable Intent & AI-Resilient Trust Layer for Agentic DPI",
        version=__version__,
    )

    @app.post("/v1/intents")
    def create_intent(req: IntentRequest):
        try:
            return core.create_intent(req.user_prompt, rails=tuple(req.rails), task=req.task)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/intents/{manifest_id}/approve")
    def approve_intent(manifest_id: str, req: ApproveRequest):
        try:
            return core.approve_intent(manifest_id, presence=req.presence)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except (PermissionError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/v1/proxy/{rail}/{action}")
    def proxy(rail: str, action: str, req: ProxyRequest,
              x_mz_token: str = Header(..., alias="x-mz-token"),
              x_mz_disclosures: str | None = Header(default=None, alias="x-mz-disclosures")):
        token = x_mz_token
        if x_mz_disclosures and token.count(".") == 2:
            token = token + "." + x_mz_disclosures
        if rail not in ("upi", "digilocker", "aa"):
            raise HTTPException(status_code=404, detail=f"unknown rail {rail!r}")
        envelope = core.enforce(rail, action, token, req.payload, req.context)
        status = 200 if envelope["decision"] == "ALLOW" else 403
        return JSONResponse(status_code=status, content=envelope)

    @app.get("/v1/log")
    def get_log():
        return {"sth": core.log.sth(), "entries": core.log.entries}

    @app.get("/v1/log/proof/{index}")
    def get_proof(index: int):
        if index < 0 or index >= len(core.log.entries):
            raise HTTPException(status_code=404, detail=f"no leaf at index {index}")
        return core.log.inclusion_proof(index)

    @app.get("/v1/receipts")
    def get_receipts():
        return core.receipt_service.receipts

    @app.get("/v1/keys")
    def get_keys():
        return {"device_jwk": core.device_key.public_jwk(), "proxy_jwk": core.proxy_key.public_jwk()}

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__,
                "log_tree_size": len(core.log.tree)}

    return app


# Module-level ASGI app so `uvicorn mandatezero.server:app --port 8787` works.
app = create_app()

# infra/attribution/attribution/api.py
from typing import Literal
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import uuid
from attribution.vpn_profile import build_ovpn

class NewEngagement(BaseModel):
    policy: dict = {}

class RotateReq(BaseModel):
    strategy: Literal["rotating-eip", "tor-exit"] | None = None

class AgentReq(BaseModel):
    agent_id: str | None = None

class ObservedReq(BaseModel):
    observed_ip: str

def build_app(orchestrator, store, pki=None, entry_host=None, target_cidr=None) -> FastAPI:
    app = FastAPI(title="Managed Attribution Control Plane")

    @app.get("/healthz")
    def healthz():
        return {"status": "ok"}

    @app.post("/engagements")
    def create(req: NewEngagement):
        eid = store.create_engagement(req.policy)
        orchestrator.start(eid)
        return {"engagement_id": eid}

    @app.post("/engagements/{eid}/rotate")
    def rotate(eid: str, req: RotateReq):
        if store.get_engagement(eid) is None:
            raise HTTPException(404, "unknown engagement")
        return orchestrator.force_rotate(eid, strategy=req.strategy).model_dump()

    @app.get("/engagements/{eid}/egress/current")
    def current(eid: str):
        ident = orchestrator.current(eid)
        if ident is None:
            raise HTTPException(404, "no current identity")
        return ident.model_dump()

    @app.get("/engagements/{eid}/history")
    def history(eid: str):
        return {"identities": store.identity_history(eid)}

    @app.post("/engagements/{eid}/agents")
    def new_agent(eid: str, req: AgentReq):
        if store.get_engagement(eid) is None:
            raise HTTPException(404, "unknown engagement")
        if pki is None or not entry_host:
            raise HTTPException(503, "vpn issuance not configured")
        agent_id = req.agent_id or uuid.uuid4().hex[:8]
        creds = pki.issue_client(f"{eid}:{agent_id}")
        ovpn = build_ovpn(entry_host, ca_cert=creds["ca_cert"], client_cert=creds["client_cert"],
                          client_key=creds["client_key"], tls_crypt=creds["tls_crypt"],
                          routes=[target_cidr] if target_cidr else None)
        return {"agent_id": agent_id, "ovpn": ovpn}

    @app.post("/engagements/{eid}/observed")
    def observed(eid: str, req: ObservedReq):
        if orchestrator.current(eid) is None:
            raise HTTPException(404, "no current identity")
        return store.record_observation(eid, req.observed_ip)

    import os
    from fastapi.responses import FileResponse
    _web = os.path.join(os.path.dirname(__file__), "..", "controlplane_web", "index.html")

    @app.get("/")
    def index():
        return FileResponse(_web)

    return app

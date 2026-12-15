# infra/attribution/attribution/api.py
from typing import Literal
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

class NewEngagement(BaseModel):
    policy: dict = {}

class RotateReq(BaseModel):
    strategy: Literal["rotating-eip", "tor-exit"] | None = None

def build_app(orchestrator, store) -> FastAPI:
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

    import os
    from fastapi.responses import FileResponse
    _web = os.path.join(os.path.dirname(__file__), "..", "controlplane_web", "index.html")

    @app.get("/")
    def index():
        return FileResponse(_web)

    return app

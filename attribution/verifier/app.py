# infra/attribution/verifier/app.py
from fastapi import FastAPI, Request

app = FastAPI(title="Egress Verifier")

@app.get("/healthz")
def healthz():
    return {"status": "ok"}

@app.get("/whoami")
def whoami(request: Request):
    # Public capture-guard oracle: trust ONLY the socket peer, never X-Forwarded-For
    # (an external caller could spoof it to fake an observed egress IP).
    observed = request.client.host if request.client else "unknown"
    return {"observed_ip": observed, "headers": dict(request.headers)}

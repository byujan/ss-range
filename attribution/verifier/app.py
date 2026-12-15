# infra/attribution/verifier/app.py
from fastapi import FastAPI, Request

app = FastAPI(title="Egress Verifier")

@app.get("/healthz")
def healthz():
    return {"status": "ok"}

@app.get("/whoami")
def whoami(request: Request):
    xff = request.headers.get("x-forwarded-for")
    if xff:
        observed = xff.split(",")[0].strip()
    else:
        observed = request.client.host if request.client else "unknown"
    return {"observed_ip": observed, "headers": dict(request.headers)}

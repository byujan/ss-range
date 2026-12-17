from fastapi.testclient import TestClient
from verifier.app import app

def test_whoami_ignores_xff():
    # Public oracle must NOT trust a spoofable X-Forwarded-For header; the observed
    # IP is always the socket peer, not the XFF value.
    c = TestClient(app)
    r = c.get("/whoami", headers={"X-Forwarded-For": "203.0.113.9, 10.0.0.1"})
    assert r.json()["observed_ip"] != "203.0.113.9"

def test_whoami_falls_back_to_peer():
    c = TestClient(app)
    r = c.get("/whoami")
    assert "observed_ip" in r.json()

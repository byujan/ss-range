import random
from fastapi.testclient import TestClient
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.tor_provider import TorEgressProvider
from attribution.orchestrator import Orchestrator
from attribution.models import EgressIdentity
from attribution.api import build_app

class StubEip:
    strategy = "rotating-eip"
    def list_candidates(self): return []
    def select(self, eid):
        return EgressIdentity(engagement_id=eid, ts="t", strategy="rotating-eip",
                              public_ip="203.0.113.9", node_id="egress-0")
    def effect(self, i): pass
    def observe(self): return self.select("")

def _client(tmp_path):
    store = Store(str(tmp_path / "s.db")); store.init_schema()
    tor = TorEgressProvider(lambda: "185.220.101.5", lambda: "c1")
    pol = RotationPolicy({"rotate_prob": 1.0, "tor_prob": 1.0}, random.Random(0))
    orch = Orchestrator(store, {"rotating-eip": StubEip(), "tor-exit": tor}, pol, lambda i: None)
    return TestClient(build_app(orch, store))

def test_full_engagement_flow(tmp_path):
    c = _client(tmp_path)
    assert c.get("/healthz").json()["status"] == "ok"
    eid = c.post("/engagements", json={"policy": {}}).json()["engagement_id"]
    cur = c.get(f"/engagements/{eid}/egress/current").json()
    assert cur["public_ip"] == "203.0.113.9"
    rot = c.post(f"/engagements/{eid}/rotate", json={"strategy": "tor-exit"}).json()
    assert rot["strategy"] == "tor-exit"
    hist = c.get(f"/engagements/{eid}/history").json()["identities"]
    assert len(hist) == 2

def test_current_404_for_unknown(tmp_path):
    c = _client(tmp_path)
    assert c.get("/engagements/nope/egress/current").status_code == 404

def test_rotate_rejects_bogus_strategy(tmp_path):
    c = _client(tmp_path)
    eid = c.post("/engagements", json={"policy": {}}).json()["engagement_id"]
    c.get(f"/engagements/{eid}/egress/current")
    r = c.post(f"/engagements/{eid}/rotate", json={"strategy": "bogus"})
    assert r.status_code == 422
    hist = c.get(f"/engagements/{eid}/history").json()["identities"]
    assert len(hist) == 1

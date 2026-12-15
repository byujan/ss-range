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
    def select(self, eid): return EgressIdentity(engagement_id=eid, ts="t",
        strategy="rotating-eip", public_ip="203.0.113.9", node_id="egress-0")
    def effect(self, i): pass
    def observe(self): return self.select("")

def test_root_serves_admin_page(tmp_path):
    store = Store(str(tmp_path/"s.db")); store.init_schema()
    orch = Orchestrator(store, {"rotating-eip": StubEip(),
        "tor-exit": TorEgressProvider(lambda:"1.1.1.1")},
        RotationPolicy({}, random.Random(0)), lambda i: None)
    c = TestClient(build_app(orch, store))
    r = c.get("/")
    assert r.status_code == 200
    assert "Managed Attribution" in r.text

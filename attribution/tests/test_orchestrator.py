import random
from attribution.state import Store
from attribution.rotation import RotationPolicy
from attribution.tor_provider import TorEgressProvider
from attribution.eip_provider import RotatingEipProvider
from attribution.models import EgressIdentity
from attribution.orchestrator import Orchestrator

class StubEip:
    strategy = "rotating-eip"
    def __init__(self, ip): self.ip = ip
    def list_candidates(self): return []
    def select(self, eid):
        return EgressIdentity(engagement_id=eid, ts="t", strategy="rotating-eip",
                              public_ip=self.ip, node_id="egress-0")
    def effect(self, i): pass
    def observe(self): return self.select("")

def _orch(tmp_path, effector=lambda i: None, rotate_prob=1.0):
    store = Store(str(tmp_path / "s.db")); store.init_schema()
    tor = TorEgressProvider(exit_checker=lambda: "185.220.101.5", circuit_namer=lambda: "c1")
    pol = RotationPolicy({"rotate_prob": rotate_prob, "tor_prob": 1.0}, random.Random(0))
    return store, Orchestrator(store, {"rotating-eip": StubEip("203.0.113.9"), "tor-exit": tor},
                               pol, effector)

def test_start_records_initial_identity(tmp_path):
    store, o = _orch(tmp_path)
    eid = store.create_engagement({})
    ident = o.start(eid)
    assert ident.strategy == "rotating-eip"
    assert store.current_identity(eid)["public_ip"] == "203.0.113.9"

def test_force_rotate_to_tor(tmp_path):
    store, o = _orch(tmp_path)
    eid = store.create_engagement({}); o.start(eid)
    ident = o.force_rotate(eid, strategy="tor-exit")
    assert ident.strategy == "tor-exit" and ident.public_ip == "185.220.101.5"

def test_failsafe_keeps_previous_identity(tmp_path):
    def boom(i): raise RuntimeError("ssm down")
    store, o = _orch(tmp_path, effector=boom)
    eid = store.create_engagement({})
    # start also effects; make start succeed first by using a non-raising effector
    o.effector = lambda i: None
    o.start(eid)
    o.effector = boom
    ident = o.force_rotate(eid, strategy="tor-exit")
    assert ident.degraded is True
    assert ident.public_ip == "203.0.113.9"   # previous working IP retained

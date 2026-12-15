from attribution.models import EgressIdentity, EgressCandidate, EgressProvider

class FakeProvider:
    strategy = "rotating-eip"
    def list_candidates(self): return [EgressCandidate(node_id="egress-0", eip="203.0.113.9")]
    def select(self, engagement_id):
        return EgressIdentity(engagement_id=engagement_id, ts="t", strategy="rotating-eip",
                              public_ip="203.0.113.9", node_id="egress-0")
    def effect(self, identity): self._live = identity.public_ip
    def observe(self):
        return EgressIdentity(engagement_id="e", ts="t", strategy="rotating-eip",
                              public_ip=self._live, node_id="egress-0")

def test_fake_provider_satisfies_contract():
    from attribution.provider import assert_provider_contract
    assert_provider_contract(FakeProvider(), "e1")

def test_identity_to_row():
    i = EgressIdentity(engagement_id="e1", ts="t", strategy="tor-exit", public_ip="198.51.100.7",
                       tor_circuit="c")
    row = i.to_row()
    assert row["strategy"] == "tor-exit" and row["degraded"] == 0 and row["node_id"] is None

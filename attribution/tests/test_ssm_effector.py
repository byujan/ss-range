from attribution.models import EgressIdentity
from attribution.ssm_effector import SsmEffector

class FakeSsm:
    def __init__(self): self.sent = []
    def send_command(self, **kw):
        self.sent.append(kw)
        return {"Command": {"CommandId": "cmd-1", "Status": "Pending"}}

def test_eip_identity_targets_node():
    ssm = FakeSsm()
    SsmEffector(ssm, "i-entry")(EgressIdentity(
        engagement_id="e", ts="t", strategy="rotating-eip",
        public_ip="203.0.113.9", node_id="i-egress-2"))
    doc = ssm.sent[0]
    assert doc["InstanceIds"] == ["i-entry"]
    assert any("i-egress-2" in line for line in doc["Parameters"]["commands"])

def test_tor_identity_targets_tor_port():
    ssm = FakeSsm()
    SsmEffector(ssm, "i-entry")(EgressIdentity(
        engagement_id="e", ts="t", strategy="tor-exit", public_ip="185.220.101.5"))
    doc = ssm.sent[0]
    assert any("9040" in line for line in doc["Parameters"]["commands"])

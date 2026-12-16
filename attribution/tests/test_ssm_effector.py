from attribution.models import EgressIdentity
from attribution.ssm_effector import SsmEffector

class FakeSsm:
    def __init__(self): self.sent = []
    def send_command(self, **kw):
        self.sent.append(kw)
        return {"Command": {"CommandId": "cmd-1", "Status": "Pending"}}

def test_eip_identity_routes_via_private_ip():
    ssm = FakeSsm()
    SsmEffector(ssm, "i-entry", target_cidr="198.51.100.5/32")(EgressIdentity(
        engagement_id="e", ts="t", strategy="rotating-eip", public_ip="203.0.113.9",
        node_id="i-egress-2", node_private_ip="10.42.0.22"))
    cmds = ssm.sent[0]["Parameters"]["commands"]
    joined = "\n".join(cmds)
    assert "10.42.0.22" in joined            # routes via the egress PRIVATE ip
    assert "198.51.100.5/32" in joined       # for the target cidr
    assert "getent" not in joined            # phase-1 bug is gone
    assert "i-egress-2" not in joined        # instance-id is not used as a host
    assert "FORWARD" in joined               # forwarding is actually enabled
    assert "POSTROUTING" in joined           # forwarded tunnel traffic is SNAT'd
    assert "MASQUERADE" in joined
    assert "10.8.0.0/24" in joined           # source is the VPN client subnet

def test_tor_identity_routes_to_tor_host():
    ssm = FakeSsm()
    SsmEffector(ssm, "i-entry", tor_host_ip="10.42.0.99")(EgressIdentity(
        engagement_id="e", ts="t", strategy="tor-exit", public_ip="185.220.101.5"))
    doc = ssm.sent[0]
    assert doc["InstanceIds"] == ["i-entry"]
    assert any("10.42.0.99" in line for line in doc["Parameters"]["commands"])

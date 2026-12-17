import json, httpx
from attribution.plugin.client import ControlPlaneClient
from attribution.plugin.vpn import VpnController

def test_client_egress_current():
    def handler(req):
        return httpx.Response(200, json={"public_ip": "203.0.113.9", "strategy": "rotating-eip"})
    transport = httpx.MockTransport(handler)
    c = ControlPlaneClient("http://cp", http=httpx.Client(transport=transport))
    assert c.egress_current("e1")["public_ip"] == "203.0.113.9"

def test_vpn_up_invokes_runner():
    calls = []
    def runner(cmd, **kw):
        calls.append(cmd)
        class R: returncode = 0; stdout = ""
        return R()
    v = VpnController("/tmp/x.ovpn", runner=runner)
    v.up()
    assert any("openvpn" in part for part in calls[0])

def test_issue_agent_and_post_observed():
    def handler(req):
        if req.url.path.endswith("/agents"):
            return httpx.Response(200, json={"agent_id": "a1", "ovpn": "client\n..."})
        if req.url.path.endswith("/observed"):
            return httpx.Response(200, json={"observed_ip": "203.0.113.9", "mismatch": False,
                                             "effected_ip": "203.0.113.9"})
        return httpx.Response(404)
    cp = ControlPlaneClient("http://cp", http=httpx.Client(transport=httpx.MockTransport(handler)))
    assert cp.issue_agent("e1", "a1")["ovpn"].startswith("client")
    assert cp.post_observed("e1", "203.0.113.9")["mismatch"] is False

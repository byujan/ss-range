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

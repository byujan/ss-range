# tests/test_vpn_profile.py
from attribution.vpn_profile import build_ovpn

def test_profile_has_inline_blocks_and_hardening():
    p = build_ovpn("1.2.3.4", ca_cert="CA", client_cert="CERT", client_key="KEY", tls_crypt="TA")
    assert "remote 1.2.3.4 1194" in p
    assert "<ca>\nCA\n</ca>" in p and "<cert>\nCERT\n</cert>" in p
    assert "<key>\nKEY\n</key>" in p and "<tls-crypt>\nTA\n</tls-crypt>" in p
    assert "cipher AES-256-GCM" in p and "auth SHA256" in p
    assert "remote-cert-tls server" in p and "tls-version-min 1.2" in p
    assert "client" in p and "dev tun" in p

def test_profile_emits_routes_before_ca():
    p = build_ovpn("1.2.3.4", ca_cert="CA", client_cert="CERT", client_key="KEY",
                   tls_crypt="TA", routes=["198.51.100.5/32"])
    assert "route 198.51.100.5 255.255.255.255" in p
    assert p.index("route 198.51.100.5") < p.index("<ca>")

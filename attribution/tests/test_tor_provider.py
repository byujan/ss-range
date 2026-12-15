from attribution.tor_provider import TorEgressProvider

def test_select_uses_injected_exit_checker():
    ips = iter(["185.220.101.1", "185.220.101.2"])
    p = TorEgressProvider(exit_checker=lambda: next(ips), circuit_namer=lambda: "circ-1")
    ident = p.select("e1")
    assert ident.strategy == "tor-exit"
    assert ident.public_ip == "185.220.101.1"
    assert ident.tor_circuit == "circ-1"
    assert p.observe().public_ip == "185.220.101.2"
    assert p.list_candidates() == []

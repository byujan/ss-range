from attribution.state import Store

def test_engagement_and_identity_roundtrip(tmp_path):
    s = Store(str(tmp_path / "s.db")); s.init_schema()
    eid = s.create_engagement({"kind": "randomized"})
    assert s.get_engagement(eid)["policy"] == {"kind": "randomized"}
    assert s.current_identity(eid) is None
    s.record_identity({"engagement_id": eid, "ts": "2026-12-14T00:00:00Z",
                       "strategy": "rotating-eip", "public_ip": "203.0.113.9",
                       "node_id": "egress-0", "asn": 64500, "geo": "US",
                       "tor_circuit": None, "degraded": 0})
    s.record_identity({"engagement_id": eid, "ts": "2026-12-14T00:01:00Z",
                       "strategy": "tor-exit", "public_ip": "198.51.100.7",
                       "node_id": None, "asn": None, "geo": None,
                       "tor_circuit": "abc", "degraded": 0})
    cur = s.current_identity(eid)
    assert cur["public_ip"] == "198.51.100.7"
    assert len(s.identity_history(eid)) == 2

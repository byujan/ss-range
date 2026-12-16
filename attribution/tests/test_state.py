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

def test_identity_persists_node_private_ip(tmp_path):
    from attribution.state import Store
    s = Store(str(tmp_path / "s.db")); s.init_schema()
    eid = s.create_engagement({})
    s.record_identity({"engagement_id": eid, "ts": "t", "strategy": "rotating-eip",
                       "public_ip": "203.0.113.9", "node_id": "i-0", "node_private_ip": "10.42.0.10",
                       "asn": None, "geo": None, "tor_circuit": None, "degraded": 0})
    assert s.current_identity(eid)["node_private_ip"] == "10.42.0.10"

def test_record_observation_flags_mismatch(tmp_path):
    from attribution.state import Store
    s = Store(str(tmp_path / "s.db")); s.init_schema()
    eid = s.create_engagement({})
    s.record_identity({"engagement_id": eid, "ts": "t", "strategy": "rotating-eip",
                       "public_ip": "203.0.113.9", "node_id": "i-0", "node_private_ip": "10.0.0.1",
                       "asn": None, "geo": None, "tor_circuit": None, "degraded": 0})
    ok = s.record_observation(eid, "203.0.113.9")
    assert ok["mismatch"] is False and ok["effected_ip"] == "203.0.113.9"
    bad = s.record_observation(eid, "198.51.100.1")
    assert bad["mismatch"] is True
    assert s.current_identity(eid)["observed_mismatch"] == 1

from attribution.models import EgressIdentity

def assert_provider_contract(p, engagement_id: str) -> None:
    cands = p.list_candidates()
    assert isinstance(cands, list)
    ident = p.select(engagement_id)
    assert isinstance(ident, EgressIdentity)
    assert ident.strategy == p.strategy
    p.effect(ident)
    observed = p.observe()
    assert observed.public_ip == ident.public_ip

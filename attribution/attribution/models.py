from typing import Literal, Protocol, runtime_checkable
from pydantic import BaseModel

Strategy = Literal["rotating-eip", "tor-exit"]

class EgressCandidate(BaseModel):
    node_id: str
    eip: str
    healthy: bool = True

class EgressIdentity(BaseModel):
    engagement_id: str
    ts: str
    strategy: Strategy
    public_ip: str
    node_id: str | None = None
    node_private_ip: str | None = None
    asn: int | None = None
    geo: str | None = None
    tor_circuit: str | None = None
    degraded: bool = False

    def to_row(self) -> dict:
        d = self.model_dump()
        d["degraded"] = 1 if self.degraded else 0
        return d

@runtime_checkable
class EgressProvider(Protocol):
    strategy: str
    def list_candidates(self) -> list[EgressCandidate]: ...
    def select(self, engagement_id: str) -> EgressIdentity: ...
    def effect(self, identity: EgressIdentity) -> None: ...
    def observe(self) -> EgressIdentity: ...

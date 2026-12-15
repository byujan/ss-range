import uuid
from datetime import datetime, timezone
from collections.abc import Callable
from attribution.models import EgressIdentity, EgressCandidate

class TorEgressProvider:
    strategy = "tor-exit"

    def __init__(self, exit_checker: Callable[[], str],
                 circuit_namer: Callable[[], str] | None = None):
        self.exit_checker = exit_checker
        self.circuit_namer = circuit_namer or (lambda: uuid.uuid4().hex[:8])

    def list_candidates(self) -> list[EgressCandidate]:
        return []

    def select(self, engagement_id: str) -> EgressIdentity:
        return EgressIdentity(
            engagement_id=engagement_id,
            ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=self.exit_checker(),
            tor_circuit=self.circuit_namer())

    def effect(self, identity: EgressIdentity) -> None:
        return None

    def observe(self) -> EgressIdentity:
        return EgressIdentity(
            engagement_id="", ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=self.exit_checker())

# infra/attribution/attribution/orchestrator.py
import logging
from datetime import datetime, timezone
from attribution.models import EgressIdentity

logger = logging.getLogger(__name__)


class Orchestrator:
    def __init__(self, store, providers: dict, policy, effector):
        self.store = store
        self.providers = providers
        self.policy = policy
        self.effector = effector

    def current(self, engagement_id: str) -> EgressIdentity | None:
        row = self.store.current_identity(engagement_id)
        if not row:
            return None
        row = {k: v for k, v in row.items() if k not in ("id",)}
        row["degraded"] = bool(row.get("degraded"))
        return EgressIdentity(**row)

    def _apply(self, engagement_id: str, strategy: str) -> EgressIdentity:
        prev = self.current(engagement_id)
        try:
            provider = self.providers[strategy]
            ident = provider.select(engagement_id)
            provider.effect(ident)
            self.effector(ident)
            self.store.record_identity(ident.to_row())
            return ident
        except Exception as exc:
            if prev is None:
                raise
            logger.warning("rotation degraded for %s: %s", engagement_id, exc)
            degraded = prev.model_copy(update={
                "ts": datetime.now(timezone.utc).isoformat(), "degraded": True})
            self.store.record_identity(degraded.to_row())
            return degraded

    def start(self, engagement_id: str) -> EgressIdentity:
        return self._apply(engagement_id, "rotating-eip")

    def maybe_rotate(self, engagement_id: str) -> EgressIdentity:
        if self.policy.should_rotate():
            return self._apply(engagement_id, self.policy.next_strategy())
        return self.current(engagement_id)

    def force_rotate(self, engagement_id: str, strategy: str | None = None) -> EgressIdentity:
        return self._apply(engagement_id, strategy or self.policy.next_strategy())

import random
from datetime import datetime, timezone
from attribution.models import EgressIdentity, EgressCandidate

class RotatingEipProvider:
    strategy = "rotating-eip"

    def __init__(self, ec2, instances: list[str], healthy: set[str] | None = None,
                 rng: random.Random | None = None):
        self.ec2 = ec2
        self.instances = instances
        self.healthy = healthy if healthy is not None else set(instances)
        self.rng = rng or random.Random()
        self._last_node = None

    def _public_ip(self, instance_id: str) -> str | None:
        d = self.ec2.describe_instances(InstanceIds=[instance_id])
        for res in d["Reservations"]:
            for inst in res["Instances"]:
                return inst.get("PublicIpAddress")
        return None

    def list_candidates(self) -> list[EgressCandidate]:
        out = []
        for iid in self.instances:
            ip = self._public_ip(iid)
            if ip:
                out.append(EgressCandidate(node_id=iid, eip=ip, healthy=iid in self.healthy))
        return out

    def select(self, engagement_id: str) -> EgressIdentity:
        healthy = [c for c in self.list_candidates() if c.healthy]
        if not healthy:
            raise RuntimeError("no healthy egress candidates")
        c = self.rng.choice(healthy)
        self._last_node = c.node_id
        return EgressIdentity(
            engagement_id=engagement_id,
            ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=c.eip, node_id=c.node_id)

    def effect(self, identity: EgressIdentity) -> None:
        # EIP already bound to the node; Layer-1 forward selection is handled by the
        # orchestrator (SSM). Nothing to do at the provider level.
        self._last_node = identity.node_id

    def observe(self) -> EgressIdentity:
        ip = self._public_ip(self._last_node) if self._last_node else None
        return EgressIdentity(
            engagement_id="", ts=datetime.now(timezone.utc).isoformat(),
            strategy=self.strategy, public_ip=ip or "", node_id=self._last_node)

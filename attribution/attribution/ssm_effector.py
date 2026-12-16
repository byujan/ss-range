# ssm_effector.py
from attribution.models import EgressIdentity

class SsmEffector:
    def __init__(self, ssm, entry_instance_id: str, target_cidr: str = "0.0.0.0/0",
                 tor_host_ip: str = "tor.internal"):
        self.ssm = ssm
        self.entry_instance_id = entry_instance_id
        self.target_cidr = target_cidr
        self.tor_host_ip = tor_host_ip

    def __call__(self, identity: EgressIdentity) -> None:
        if identity.strategy == "tor-exit":
            # TOR middle-hop is deferred (see 2026-12-16 spec, follow-on #1).
            nexthop = self.tor_host_ip
        else:
            nexthop = identity.node_private_ip
            if not nexthop:
                raise RuntimeError("rotating-eip identity has no node_private_ip")
        cmds = [
            "iptables -C FORWARD -i tun+ -j ACCEPT 2>/dev/null || iptables -A FORWARD -i tun+ -j ACCEPT",
            "iptables -C FORWARD -o tun+ -j ACCEPT 2>/dev/null || iptables -A FORWARD -o tun+ -j ACCEPT",
            # SNAT forwarded tunnel traffic to the entry's VPC IP so the egress node
            # sees a VPC-internal source its SG accepts (and the return path works via conntrack).
            "iptables -t nat -C POSTROUTING -s 10.8.0.0/24 -j MASQUERADE 2>/dev/null || "
            "iptables -t nat -A POSTROUTING -s 10.8.0.0/24 -j MASQUERADE",
            f"ip route replace {self.target_cidr} via {nexthop}",
        ]
        resp = self.ssm.send_command(
            InstanceIds=[self.entry_instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": cmds})
        status = resp.get("Command", {}).get("Status")
        if status not in ("Pending", "InProgress", "Success"):
            raise RuntimeError(f"SSM send failed: {status}")

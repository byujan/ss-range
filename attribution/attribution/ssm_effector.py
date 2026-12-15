# infra/attribution/attribution/ssm_effector.py
from attribution.models import EgressIdentity

class SsmEffector:
    def __init__(self, ssm, entry_instance_id: str, tor_host_ip: str = "tor.internal"):
        self.ssm = ssm
        self.entry_instance_id = entry_instance_id
        self.tor_host_ip = tor_host_ip

    def __call__(self, identity: EgressIdentity) -> None:
        if identity.strategy == "tor-exit":
            cmds = [
                "iptables -t nat -F ATTRIB_FWD || iptables -t nat -N ATTRIB_FWD",
                f"iptables -t nat -A ATTRIB_FWD -j DNAT --to-destination {self.tor_host_ip}:9040",
            ]
        else:
            cmds = [
                "iptables -t nat -F ATTRIB_FWD || iptables -t nat -N ATTRIB_FWD",
                f"# route tunnel traffic via egress node {identity.node_id}",
                f"ip route replace default via $(getent hosts {identity.node_id} | awk '{{print $1}}')",
            ]
        resp = self.ssm.send_command(
            InstanceIds=[self.entry_instance_id],
            DocumentName="AWS-RunShellScript",
            Parameters={"commands": cmds})
        status = resp.get("Command", {}).get("Status")
        if status not in ("Pending", "InProgress", "Success"):
            raise RuntimeError(f"SSM send failed: {status}")

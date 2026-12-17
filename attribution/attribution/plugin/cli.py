import argparse, json, os
from attribution.plugin.client import ControlPlaneClient
from attribution.plugin.vpn import VpnController

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="attrib")
    p.add_argument("--ovpn", default=os.environ.get("ATTRIB_OVPN", "/etc/attrib/client.ovpn"))
    p.add_argument("--control-plane", default=os.environ.get("ATTRIB_CP", "http://localhost:8000"))
    p.add_argument("--engagement", default=os.environ.get("ATTRIB_ENGAGEMENT", ""))
    p.add_argument("--verifier", default=os.environ.get("ATTRIB_VERIFIER", ""))
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("up", "down", "status", "egress", "report"):
        sub.add_parser(name)
    args = p.parse_args(argv)
    vpn = VpnController(args.ovpn)
    if args.cmd == "up":
        if args.engagement and not os.path.exists(args.ovpn):
            cp = ControlPlaneClient(args.control_plane)
            prof = cp.issue_agent(args.engagement)
            os.makedirs(os.path.dirname(args.ovpn) or ".", exist_ok=True)
            with open(args.ovpn, "w") as f:
                f.write(prof["ovpn"])
        vpn.up(); print("tunnel starting"); return 0
    if args.cmd == "down":
        vpn.down(); print("tunnel stopped"); return 0
    if args.cmd == "status":
        print(vpn.status()); return 0
    if args.cmd == "egress":
        cp = ControlPlaneClient(args.control_plane)
        print(json.dumps(cp.egress_current(args.engagement), indent=2)); return 0
    if args.cmd == "report":
        cp = ControlPlaneClient(args.control_plane)
        observed = cp.whoami(args.verifier)
        print(json.dumps(cp.post_observed(args.engagement, observed), indent=2)); return 0
    return 1

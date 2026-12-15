import argparse, json, os
from attribution.plugin.client import ControlPlaneClient
from attribution.plugin.vpn import VpnController

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="attrib")
    p.add_argument("--ovpn", default=os.environ.get("ATTRIB_OVPN", "/etc/attrib/client.ovpn"))
    p.add_argument("--control-plane", default=os.environ.get("ATTRIB_CP", "http://localhost:8000"))
    p.add_argument("--engagement", default=os.environ.get("ATTRIB_ENGAGEMENT", ""))
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("up", "down", "status", "egress"):
        sub.add_parser(name)
    args = p.parse_args(argv)
    vpn = VpnController(args.ovpn)
    if args.cmd == "up":
        vpn.up(); print("tunnel starting"); return 0
    if args.cmd == "down":
        vpn.down(); print("tunnel stopped"); return 0
    if args.cmd == "status":
        print(vpn.status()); return 0
    if args.cmd == "egress":
        cp = ControlPlaneClient(args.control_plane)
        print(json.dumps(cp.egress_current(args.engagement), indent=2)); return 0
    return 1

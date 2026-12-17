# attribution/vpn_profile.py
import ipaddress

def build_ovpn(remote_host: str, ca_cert: str, client_cert: str, client_key: str,
               tls_crypt: str, remote_port: int = 1194,
               cipher: str = "AES-256-GCM", auth: str = "SHA256",
               routes: list[str] | None = None) -> str:
    route_lines = []
    for cidr in routes or []:
        net = ipaddress.ip_network(cidr, strict=False)
        route_lines.append(f"route {net.network_address} {net.netmask}")
    return "\n".join([
        "client", "dev tun", "proto udp",
        f"remote {remote_host} {remote_port}",
        "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
        "remote-cert-tls server", "tls-version-min 1.2",
        f"cipher {cipher}", f"auth {auth}", "verb 3",
        *route_lines,
        f"<ca>\n{ca_cert}\n</ca>",
        f"<cert>\n{client_cert}\n</cert>",
        f"<key>\n{client_key}\n</key>",
        f"<tls-crypt>\n{tls_crypt}\n</tls-crypt>",
        "",
    ])

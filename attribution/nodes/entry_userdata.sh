#!/usr/bin/env bash
set -euo pipefail
dnf install -y openvpn iptables || yum install -y openvpn iptables
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-attrib.conf
mkdir -p /etc/attrib
# OpenVPN server config is delivered out-of-band (SSM) with keys; placeholder unit here.
cat > /etc/attrib/README <<'EOT'
Entry node: OpenVPN server terminates the tunnel. The control plane pushes the
server config + forward target (which egress node to route through) via SSM.
EOT

#!/usr/bin/env bash
set -euo pipefail
dnf install -y openvpn iptables || yum install -y openvpn iptables
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-attrib.conf
mkdir -p /etc/attrib
# server.conf references materials the control plane pushes via SSM (ca/server/ta).
cat > /etc/attrib/server.conf <<'EOT'
dev tun
proto udp
port 1194
topology subnet
server 10.8.0.0 255.255.255.0
ca /etc/attrib/ca.crt
cert /etc/attrib/server.crt
key /etc/attrib/server.key
tls-crypt /etc/attrib/ta.key
dh none
cipher AES-256-GCM
auth SHA256
tls-version-min 1.2
keepalive 10 60
persist-key
persist-tun
duplicate-cn
verb 3
EOT
cat > /etc/systemd/system/attrib-openvpn.service <<'EOT'
[Unit]
Description=Attrib OpenVPN server
After=network.target
[Service]
ExecStart=/usr/sbin/openvpn --config /etc/attrib/server.conf
Restart=always
[Install]
WantedBy=multi-user.target
EOT
systemctl daemon-reload
# started once materials are present (pushed via SSM); enable so it survives reboot.
systemctl enable attrib-openvpn || true

#!/usr/bin/env bash
set -euo pipefail
dnf install -y iptables || yum install -y iptables
sysctl -w net.ipv4.ip_forward=1
echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-attrib.conf
IFACE="$(ip route show default | awk '/default/ {print $5; exit}')"
iptables -t nat -C POSTROUTING -o "$IFACE" -j MASQUERADE 2>/dev/null \
  || iptables -t nat -A POSTROUTING -o "$IFACE" -j MASQUERADE
iptables -C FORWARD -j ACCEPT 2>/dev/null || iptables -A FORWARD -j ACCEPT

#!/usr/bin/env bash
set -euo pipefail
dnf install -y tor || yum install -y tor
# Client-only. No ORPort, no ExitRelay. Transparent proxy for routed traffic.
cat > /etc/tor/torrc <<'EOT'
SocksPort 0
TransPort 0.0.0.0:9040
DNSPort 0.0.0.0:5353
RunAsDaemon 1
EOT
systemctl enable tor
systemctl restart tor
